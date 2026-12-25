// SPDX-License-Identifier: GPL-2.0
/*
 * Scheduler topology setup/handling methods
 */

#include <linux/sched/isolation.h>
#include <linux/sched/clock.h>
#include <linux/bsearch.h>
#include "sched.h"

#ifndef __SAFE_C__
#ifndef _Capability
#define _Capability(x)
#define _Guarded_by(x)
#define _Requires(x)
#define _Acquires(x)
#define _Releases(x)
#endif
#endif

struct _Capability("mutex") safec_sched_domains_cap {
	struct mutex lock;
};
static struct safec_sched_domains_cap safec_sched_domains_lock = {
	.lock = __MUTEX_INITIALIZER(safec_sched_domains_lock.lock),
};

DEFINE_MUTEX(sched_domains_mutex);
__unsafe static __always_inline void safec_sched_domains_lock_acquire(void)
	_Acquires(&safec_sched_domains_lock)
{
	mutex_lock(&sched_domains_mutex);
}
__unsafe static __always_inline void safec_sched_domains_lock_release(void)
	_Releases(&safec_sched_domains_lock)
{
	mutex_unlock(&sched_domains_mutex);
}
__unsafe static __always_inline void safec_sched_domains_init_assume_lock(void)
	_Acquires(&safec_sched_domains_lock)
{
}
__unsafe static __always_inline void safec_sched_domains_init_drop_lock(void)
	_Releases(&safec_sched_domains_lock)
{
}
void sched_domains_mutex_lock(void)
{
	mutex_lock(&sched_domains_mutex);
}
void sched_domains_mutex_unlock(void)
{
	mutex_unlock(&sched_domains_mutex);
}

/* Protected by sched_domains_mutex: */
static cpumask_var_t sched_domains_llc_id_allocmask _Guarded_by(safec_sched_domains_lock);
static cpumask_var_t sched_domains_tmpmask _Guarded_by(safec_sched_domains_lock);
static cpumask_var_t sched_domains_tmpmask2 _Guarded_by(safec_sched_domains_lock);
static _Atomic int max_lid;

static int __init sched_debug_setup(char *__safec_nullable str)
{
	sched_debug_verbose = true;

	return 0;
}
early_param("sched_verbose", sched_debug_setup);

#ifdef CONFIG_SCHED_SMT
__unsafe static bool sched_smt_asym_packing __read_mostly;

static int __init setup_sched_smt_asym_packing(char *__safec_nullable str)
{
	int is_on;

	if (!str)
		return 0;

	__unsafe {
		is_on = !strcmp(str, "on");
	}
	if (!is_on)
		return 0;

	sched_smt_asym_packing = true;
	return 1;
}
__setup("sched_smt_asym_packing=", setup_sched_smt_asym_packing);
#endif

static inline bool sched_debug(void)
{
	return sched_debug_verbose;
}

#ifdef __SAFE_C__
typedef struct sd_data *__single sched_sdd_ptr_t;
#else
typedef struct sd_data *sched_sdd_ptr_t;
#endif
#define sched_free_percpu(p) free_percpu(p)

__unsafe static inline sched_sdd_ptr_t sched_sd_get_sdd(struct sched_domain *sd)
{
	return (sched_sdd_ptr_t)sd->private;
}

__unsafe static inline void sched_sd_set_sdd(struct sched_domain *sd, struct sd_data *sdd)
{
	sd->private = sdd;
}

__unsafe static inline struct cpumask *safec_sd_span(struct sched_domain *sd)
{
	return sched_domain_span(sd);
}

__unsafe static inline const struct cpumask *
safec_sd_span_const(const struct sched_domain *sd)
{
	return sched_domain_span((struct sched_domain *)sd);
}

__unsafe static inline struct sched_domain *__safec_nullable
safec_sd_parent(struct sched_domain *sd)
{
	return sd->parent;
}

__unsafe static inline void
safec_sd_set_parent(struct sched_domain *sd, struct sched_domain *__safec_nullable p)
{
	sd->parent = p;
}

__unsafe static inline struct sched_domain *__safec_nullable
safec_sd_child(const struct sched_domain *sd)
{
	return sd->child;
}

__unsafe static inline void
safec_sd_set_child(struct sched_domain *sd, struct sched_domain *__safec_nullable c)
{
	sd->child = c;
}

__unsafe static inline struct sched_group *__safec_nullable
safec_sd_groups(struct sched_domain *sd)
{
	return sd->groups;
}

__unsafe static inline const struct sched_group *__safec_nullable
safec_sd_groups_const(const struct sched_domain *sd)
{
	return sd->groups;
}

__unsafe static inline void
safec_sd_set_groups(struct sched_domain *sd, struct sched_group *sg)
{
	sd->groups = sg;
}

__unsafe static inline struct sched_domain_shared *__safec_nullable
safec_sd_shared(struct sched_domain *sd)
{
	return sd->shared;
}

__unsafe static inline void
safec_sd_set_shared(struct sched_domain *sd,
		    struct sched_domain_shared *__safec_nullable sds)
{
	sd->shared = sds;
}

static inline struct sched_group *__safec_nullable
safec_sg_next(const struct sched_group *sg)
{
	__unsafe {
		return sg->next;
	}
}

static inline struct sched_group_capacity *__safec_nullable
safec_sg_sgc(const struct sched_group *sg)
{
	__unsafe {
		return sg->sgc;
	}
}

static inline void
safec_sg_set_sgc(struct sched_group *sg, struct sched_group_capacity *sgc)
{
	__unsafe {
		sg->sgc = sgc;
	}
}

__unsafe static inline const char *__null_terminated __safec_nullable
safec_sd_name(const struct sched_domain *sd)
{
	return sd->name;
}

__unsafe static inline const struct cpumask *
safec_sg_span_const(const struct sched_group *sg)
{
	return sched_group_span((struct sched_group *)sg);
}

__unsafe static inline const struct cpumask *
safec_group_balance_mask_const(const struct sched_group *sg)
{
	return group_balance_mask((struct sched_group *)sg);
}

static inline uintptr_t
safec_sg_addr(const struct sched_group *sg)
{
	return (uintptr_t)sg;
}

static inline struct sd_data *
safec_tl_sdd(struct sched_domain_topology_level *tl)
{
	return &tl->data;
}

__unsafe static inline bool
safec_tl_has_mask(const struct sched_domain_topology_level *tl)
{
	return !!tl->mask;
}

__unsafe static inline const struct cpumask *
safec_tl_call_mask(struct sched_domain_topology_level *tl, int cpu)
{
	return tl->mask(tl, cpu);
}

__unsafe static inline int
safec_tl_call_flags(const struct sched_domain_topology_level *tl)
{
	return tl->sd_flags ? (*tl->sd_flags)() : 0;
}

__unsafe static inline const char *_Static __null_terminated
safec_sd_flag_name(unsigned int idx)
{
	extern const struct sd_flag_debug sd_flag_debug[__SD_FLAG_CNT];

	return sd_flag_debug[idx].name;
}

static inline void
safec_sg_set_asym_prefer_cpu(struct sched_group *sg, int cpu)
{
	WRITE_ONCE(sg->asym_prefer_cpu, cpu);
}

__unsafe static inline struct sched_domain *__safec_nullable
safec_highest_flag_domain_rq(struct rq *rq, int flag)
{
	return highest_flag_domain(rq->cpu, flag);
}

__unsafe static inline struct sched_domain *__safec_nullable
safec_lowest_flag_domain_rq(struct rq *rq, int flag)
{
	return lowest_flag_domain(rq->cpu, flag);
}

__unsafe static inline bool
safec_has_lowest_flag_domain(int cpu, int flag)
{
	return !!lowest_flag_domain(cpu, flag);
}

__unsafe static inline const struct cpumask *_Static
safec_housekeeping_domain_cpumask(void)
{
	return housekeeping_cpumask(HK_TYPE_DOMAIN);
}

__unsafe static inline const char *__null_terminated
safec_boot_str(char *str)
{
	return __unsafe_forge_null_terminated(const char *, str);
}

struct safec_sg_ring {
	struct sched_group *_Unchecked __safec_nullable first;
	struct sched_group *_Unchecked __safec_nullable last;
};

__unsafe static inline void
safec_sg_ring_push(struct safec_sg_ring *r, const struct sched_group *sg)
{
	struct sched_group *s = (struct sched_group *)sg;

	if (!r->first)
		r->first = s;
	if (r->last)
		r->last->next = s;
	r->last = s;
	s->next = r->first;
}

__unsafe static inline void
safec_sg_ring_push_owned(struct safec_sg_ring *r, struct sched_group *_Owned sg)
{
	struct sched_group *raw = __unsafe_forge_single(struct sched_group *, sg);

	if (!r->first)
		r->first = raw;
	if (r->last)
		r->last->next = raw;
	r->last = raw;
	raw->next = r->first;
}

__unsafe static inline struct sched_group *__safec_nullable
safec_sg_ring_first(const struct safec_sg_ring *r)
{
	return __unsafe_forge_single(struct sched_group *__safec_nullable,
				     r->first);
}

__unsafe static inline bool
safec_sg_ring_finish(struct sched_domain *sd, const struct safec_sg_ring *r)
{
	if (!r->first || !r->last)
		return false;
	sd->groups = r->first;
	return true;
}

__unsafe static inline struct sched_domain *__safec_nullable
safec_sdd_sd(const struct sd_data *sdd, int cpu)
{
	return *per_cpu_ptr(sdd->sd, cpu);
}

__unsafe static inline void
safec_sdd_set_sd(sched_sdd_ptr_t sdd, int cpu, struct sched_domain *__safec_nullable sd)
{
	*per_cpu_ptr(sdd->sd, cpu) = sd;
}

__unsafe static inline struct sched_group *__safec_nullable
safec_sdd_sg(sched_sdd_ptr_t sdd, int cpu)
{
	return *per_cpu_ptr(sdd->sg, cpu);
}

__unsafe static inline void
safec_sdd_set_sg(sched_sdd_ptr_t sdd, int cpu, struct sched_group *__safec_nullable sg)
{
	*per_cpu_ptr(sdd->sg, cpu) = sg;
}

__unsafe static inline struct sched_group_capacity *__safec_nullable
safec_sdd_sgc(sched_sdd_ptr_t sdd, int cpu)
{
	return *per_cpu_ptr(sdd->sgc, cpu);
}

__unsafe static inline void
safec_sdd_set_sgc(sched_sdd_ptr_t sdd, int cpu,
		  struct sched_group_capacity *__safec_nullable sgc)
{
	*per_cpu_ptr(sdd->sgc, cpu) = sgc;
}

__unsafe static inline struct sched_domain *__safec_nullable
safec_rq_deref_sd(struct rq *rq)
{
	return rcu_dereference_sched_domain(rq->sd);
}

__unsafe static inline void
safec_rq_set_rd(struct rq *rq, struct root_domain *rd)
{
	rq->rd = rd;
}

__unsafe static inline void
safec_rq_set_sd(struct rq *rq, struct sched_domain *__safec_nullable sd)
{
	rcu_assign_pointer(rq->sd, sd);
}

#define SD_FLAG(_name, mflags) [__##_name] = { .meta_flags = mflags, .name = #_name },
const struct sd_flag_debug sd_flag_debug[__SD_FLAG_CNT] = {
#include <linux/sched/sd_flags.h>
};
#undef SD_FLAG

static int sched_domain_debug_one(struct sched_domain *sd, int cpu, int level,
				  struct cpumask *groupmask)
{
	struct sched_group *__safec_nullable first_group = safec_sd_groups(sd);
	struct sched_group *__safec_nullable group = first_group;
	const struct cpumask *sd_span = safec_sd_span_const(sd);
	unsigned long flags = sd->flags;
	unsigned int idx;

	cpumask_clear(groupmask);

	printk(KERN_DEBUG "%*s domain-%d: ", level, "", level);
	printk(KERN_CONT "span=%*pbl level=%s\n",
	       cpumask_pr_args(sd_span), safec_sd_name(sd));

	if (!cpumask_test_cpu(cpu, sd_span)) {
		printk(KERN_ERR "ERROR: domain->span does not contain CPU%d\n", cpu);
	}
	if (group && !cpumask_test_cpu(cpu, sched_group_span(group))) {
		printk(KERN_ERR "ERROR: domain->groups does not contain CPU%d\n", cpu);
	}

	for_each_set_bit(idx, &flags, __SD_FLAG_CNT) {
		unsigned int flag = BIT(idx);
		unsigned int meta_flags = sd_flag_debug[idx].meta_flags;
		struct sched_domain *__safec_nullable child = safec_sd_child(sd);
		struct sched_domain *__safec_nullable parent;

		if ((meta_flags & SDF_SHARED_CHILD) && child &&
		    !(child->flags & flag))
			printk(KERN_ERR "ERROR: flag %s set here but not in child\n",
			       safec_sd_flag_name(idx));

		parent = safec_sd_parent(sd);
		if ((meta_flags & SDF_SHARED_PARENT) && parent &&
		    !(parent->flags & flag))
			printk(KERN_ERR "ERROR: flag %s set here but not in parent\n",
			       safec_sd_flag_name(idx));
	}

	printk(KERN_DEBUG "%*s groups:", level + 1, "");
	first_group = safec_sd_groups(sd);
	group = first_group;
	do {
		struct sched_group_capacity *__safec_nullable sgc;
		struct sched_domain *__safec_nullable child;

		if (!group) {
			printk("\n");
			printk(KERN_ERR "ERROR: group is NULL\n");
			break;
		}

		if (cpumask_empty(safec_sg_span_const(group))) {
			printk(KERN_CONT "\n");
			printk(KERN_ERR "ERROR: empty group\n");
			break;
		}

		if (!(sd->flags & SD_NUMA) &&
		    cpumask_intersects(groupmask, safec_sg_span_const(group))) {
			printk(KERN_CONT "\n");
			printk(KERN_ERR "ERROR: repeated CPUs\n");
			break;
		}

		cpumask_or(groupmask, groupmask, safec_sg_span_const(group));

		sgc = safec_sg_sgc(group);
		if (!sgc)
			break;

		printk(KERN_CONT " %d:{ span=%*pbl",
				sgc->id,
				cpumask_pr_args(safec_sg_span_const(group)));

		if ((sd->flags & SD_NUMA) &&
		    !cpumask_equal(safec_group_balance_mask_const(group),
				   safec_sg_span_const(group))) {
			printk(KERN_CONT " mask=%*pbl",
				cpumask_pr_args(safec_group_balance_mask_const(group)));
		}

		if (sgc->capacity != SCHED_CAPACITY_SCALE)
			printk(KERN_CONT " cap=%lu", sgc->capacity);

		child = safec_sd_child(sd);
		if (group == first_group && child &&
		    !cpumask_equal(safec_sd_span_const(child),
				   safec_sg_span_const(group))) {
			printk(KERN_ERR "ERROR: domain->groups does not match domain->child\n");
		}

		printk(KERN_CONT " }");

		group = safec_sg_next(group);

		if (group != first_group)
			printk(KERN_CONT ",");

	} while (group != first_group);
	printk(KERN_CONT "\n");

	if (!cpumask_equal(safec_sd_span_const(sd), groupmask))
		printk(KERN_ERR "ERROR: groups don't span domain->span\n");

	{
		struct sched_domain *__safec_nullable parent = safec_sd_parent(sd);

		if (parent &&
		    !cpumask_subset(groupmask, safec_sd_span(parent)))
			printk(KERN_ERR "ERROR: parent span is not a superset of domain->span\n");
	}
	return 0;
}

static void sched_domain_debug(struct sched_domain *__safec_nullable sd, int cpu)
	_Requires(&safec_sched_domains_lock)
{
	int level = 0;

	if (!sched_debug_verbose)
		return;

	if (!sd) {
		printk(KERN_DEBUG "CPU%d attaching NULL sched-domain.\n", cpu);
		return;
	}

	printk(KERN_DEBUG "CPU%d attaching sched-domain(s):\n", cpu);

	for (;;) {
		if (sched_domain_debug_one(sd, cpu, level, sched_domains_tmpmask))
			break;
		level++;
		sd = safec_sd_parent(sd);
		if (!sd)
			break;
	}
}

/* Generate a mask of SD flags with the SDF_NEEDS_GROUPS metaflag */
#define SD_FLAG(name, mflags) (name * !!((mflags) & SDF_NEEDS_GROUPS)) |
static const unsigned int SD_DEGENERATE_GROUPS_MASK =
#include <linux/sched/sd_flags.h>
0;
#undef SD_FLAG

static int sd_degenerate(const struct sched_domain *sd)
{
	const struct sched_group *__safec_nullable groups = safec_sd_groups_const(sd);

	if (cpumask_weight(safec_sd_span_const(sd)) == 1)
		return 1;

	/* Following flags need at least 2 groups */
	if ((sd->flags & SD_DEGENERATE_GROUPS_MASK) &&
	    groups && (groups != safec_sg_next(groups)))
		return 0;

	/* Following flags don't use groups */
	if (sd->flags & (SD_WAKE_AFFINE))
		return 0;

	return 1;
}

static int
sd_parent_degenerate(const struct sched_domain *sd, const struct sched_domain *parent)
{
	unsigned long cflags = sd->flags, pflags = parent->flags;
	const struct sched_group *__safec_nullable groups;

	if (sd_degenerate(parent))
		return 1;

	if (!cpumask_equal(safec_sd_span_const(sd), safec_sd_span_const(parent)))
		return 0;

	/* Flags needing groups don't count if only 1 group in parent */
	groups = safec_sd_groups_const(parent);
	if (groups && groups == safec_sg_next(groups))
		pflags &= ~SD_DEGENERATE_GROUPS_MASK;

	if (~cflags & pflags)
		return 0;

	return 1;
}

#if defined(CONFIG_ENERGY_MODEL) && defined(CONFIG_CPU_FREQ_GOV_SCHEDUTIL)
DEFINE_STATIC_KEY_FALSE(sched_energy_present);
static unsigned int sysctl_sched_energy_aware = 1;
static DEFINE_MUTEX(sched_energy_mutex);
static bool sched_energy_update;

static bool sched_is_eas_possible(const struct cpumask *cpu_mask)
{
	bool any_asym_capacity = false;
	int i;

	/* EAS is enabled for asymmetric CPU capacity topologies. */
	for_each_cpu(i, cpu_mask) {
		if (safec_has_sd_asym_cpucapacity(i)) {
			any_asym_capacity = true;
			break;
		}
	}
	if (!any_asym_capacity) {
		if (sched_debug()) {
			pr_info("rd %*pbl: Checking EAS, CPUs do not have asymmetric capacities\n",
				cpumask_pr_args(cpu_mask));
		}
		return false;
	}

	/* EAS definitely does *not* handle SMT */
	if (sched_smt_active()) {
		if (sched_debug()) {
			pr_info("rd %*pbl: Checking EAS, SMT is not supported\n",
				cpumask_pr_args(cpu_mask));
		}
		return false;
	}

	if (!arch_scale_freq_invariant()) {
		if (sched_debug()) {
			pr_info("rd %*pbl: Checking EAS: frequency-invariant load tracking not yet supported",
				cpumask_pr_args(cpu_mask));
		}
		return false;
	}

	if (!cpufreq_ready_for_eas(cpu_mask)) {
		if (sched_debug()) {
			pr_info("rd %*pbl: Checking EAS: cpufreq is not ready\n",
				cpumask_pr_args(cpu_mask));
		}
		return false;
	}

	return true;
}

void rebuild_sched_domains_energy(void)
{
	mutex_lock(&sched_energy_mutex);
	sched_energy_update = true;
	rebuild_sched_domains();
	sched_energy_update = false;
	mutex_unlock(&sched_energy_mutex);
}

#ifdef CONFIG_SYSCTL
static int sched_energy_aware_handler(const struct ctl_table *table, int write,
		void *buffer, size_t *lenp, loff_t *ppos)
{
	int ret;

	if (write && !capable(CAP_SYS_ADMIN))
		return -EPERM;

	if (!sched_is_eas_possible(cpu_active_mask)) {
		if (write) {
			return -EOPNOTSUPP;
		} else {
			*lenp = 0;
			return 0;
		}
	}

	ret = proc_dointvec_minmax(table, write, buffer, lenp, ppos);
	if (!ret && write) {
		if (sysctl_sched_energy_aware != sched_energy_enabled())
			rebuild_sched_domains_energy();
	}

	return ret;
}

static const struct ctl_table sched_energy_aware_sysctls[] = {
	{
		.procname       = "sched_energy_aware",
		.data           = &sysctl_sched_energy_aware,
		.maxlen         = sizeof(unsigned int),
		.mode           = 0644,
		.proc_handler   = sched_energy_aware_handler,
		.extra1         = SYSCTL_ZERO,
		.extra2         = SYSCTL_ONE,
	},
};

static int __init sched_energy_aware_sysctl_init(void)
{
	register_sysctl_init("kernel", sched_energy_aware_sysctls);
	return 0;
}

late_initcall(sched_energy_aware_sysctl_init);
#endif /* CONFIG_SYSCTL */

static void free_pd(struct perf_domain *__safec_nullable pd)
{
	struct perf_domain *tmp;

	while (pd) {
		tmp = pd->next;
		kfree(pd);
		pd = tmp;
	}
}

static struct perf_domain *find_pd(struct perf_domain *pd, int cpu)
{
	while (pd) {
		if (cpumask_test_cpu(cpu, perf_domain_span(pd)))
			return pd;
		pd = pd->next;
	}

	return NULL;
}

static struct perf_domain *pd_init(int cpu)
{
	struct em_perf_domain *obj = em_cpu_get(cpu);
	struct perf_domain *pd;

	if (!obj) {
		if (sched_debug())
			pr_info("%s: no EM found for CPU%d\n", __func__, cpu);
		return NULL;
	}

	pd = kzalloc_obj(*pd);
	if (!pd)
		return NULL;
	pd->em_pd = obj;

	return pd;
}

static void perf_domain_debug(const struct cpumask *cpu_map,
						struct perf_domain *pd)
{
	if (!sched_debug() || !pd)
		return;

	printk(KERN_DEBUG "root_domain %*pbl:", cpumask_pr_args(cpu_map));

	while (pd) {
		printk(KERN_CONT " pd%d:{ cpus=%*pbl nr_pstate=%d }",
				cpumask_first(perf_domain_span(pd)),
				cpumask_pr_args(perf_domain_span(pd)),
				em_pd_nr_perf_states(pd->em_pd));
		pd = pd->next;
	}

	printk(KERN_CONT "\n");
}

static void destroy_perf_domain_rcu(struct rcu_head *rp)
{
	struct perf_domain *pd;

	pd = container_of(rp, struct perf_domain, rcu);
	free_pd(pd);
}

static void sched_energy_set(bool has_eas)
{
	if (!has_eas && sched_energy_enabled()) {
		if (sched_debug())
			pr_info("%s: stopping EAS\n", __func__);
		static_branch_disable_cpuslocked(&sched_energy_present);
	} else if (has_eas && !sched_energy_enabled()) {
		if (sched_debug())
			pr_info("%s: starting EAS\n", __func__);
		static_branch_enable_cpuslocked(&sched_energy_present);
	}
}

/*
 * EAS can be used on a root domain if it meets all the following conditions:
 *    1. an Energy Model (EM) is available;
 *    2. the SD_ASYM_CPUCAPACITY flag is set in the sched_domain hierarchy.
 *    3. no SMT is detected.
 *    4. schedutil is driving the frequency of all CPUs of the rd;
 *    5. frequency invariance support is present;
 */
static bool build_perf_domains(const struct cpumask *cpu_map)
{
	int i;
	struct perf_domain *pd = NULL, *tmp;
	int cpu = cpumask_first(cpu_map);
	struct root_domain *rd = cpu_rq(cpu)->rd;

	if (!sysctl_sched_energy_aware)
		goto free;

	if (!sched_is_eas_possible(cpu_map))
		goto free;

	for_each_cpu(i, cpu_map) {
		/* Skip already covered CPUs. */
		if (find_pd(pd, i))
			continue;

		/* Create the new pd and add it to the local list. */
		tmp = pd_init(i);
		if (!tmp)
			goto free;
		tmp->next = pd;
		pd = tmp;
	}

	perf_domain_debug(cpu_map, pd);

	/* Attach the new list of performance domains to the root domain. */
	tmp = rd->pd;
	rcu_assign_pointer(rd->pd, pd);
	if (tmp)
		call_rcu(&tmp->rcu, destroy_perf_domain_rcu);

	return !!pd;

free:
	free_pd(pd);
	tmp = rd->pd;
	rcu_assign_pointer(rd->pd, NULL);
	if (tmp)
		call_rcu(&tmp->rcu, destroy_perf_domain_rcu);

	return false;
}
#else /* !(CONFIG_ENERGY_MODEL && CONFIG_CPU_FREQ_GOV_SCHEDUTIL): */
static void free_pd(struct perf_domain *__safec_nullable pd) { }
#endif /* !(CONFIG_ENERGY_MODEL && CONFIG_CPU_FREQ_GOV_SCHEDUTIL) */

__unsafe static void free_rootdomain(struct rcu_head *rcu)
{
	struct root_domain *rd = container_of(rcu, struct root_domain, rcu);

	cpupri_cleanup(&rd->cpupri);
	cpudl_cleanup(&rd->cpudl);
	free_cpumask_var(rd->dlo_mask);
	free_cpumask_var(rd->rto_mask);
	free_cpumask_var(rd->online);
	free_cpumask_var(rd->span);
	free_pd(rd->pd);
	kfree(rd);
}

__unsafe static inline void safec_rq_attach_dl_servers(struct rq *rq)
{
	if (rq->fair_server.dl_server)
		__dl_server_attach_root(&rq->fair_server, rq);

#ifdef CONFIG_SCHED_CLASS_EXT
	if (rq->ext_server.dl_server)
		__dl_server_attach_root(&rq->ext_server, rq);
#endif
}

__unsafe static __always_inline void
__ksc_rq_attach_root_impl(struct rq *rq, struct root_domain *rd)
{
	struct root_domain *__safec_nullable old_rd;
	struct rq_flags rf;

	rq_lock_irqsave(rq, &rf);
	old_rd = safec_rq_rd(rq);

	if (old_rd) {
		if (cpumask_test_cpu(rq->cpu, old_rd->online))
			set_rq_offline(rq);

		cpumask_clear_cpu(rq->cpu, old_rd->span);

		/*
		 * If we don't want to free the old_rd yet then
		 * set old_rd to NULL to skip the freeing later
		 * in this function:
		 */
		if (!atomic_dec_and_test(&old_rd->refcount))
			old_rd = NULL;
	}

	atomic_inc(&rd->refcount);
	safec_rq_set_rd(rq, rd);

	cpumask_set_cpu(rq->cpu, rd->span);
	if (cpumask_test_cpu(rq->cpu, cpu_active_mask))
		set_rq_online(rq);

	/*
	 * Because the rq is not a task, dl_add_task_root_domain() did not
	 * move the fair server bw to the rd if it already started.
	 * Add it now.
	 */
	safec_rq_attach_dl_servers(rq);

	rq_unlock_irqrestore(rq, &rf);

	if (old_rd)
		call_rcu(&old_rd->rcu, free_rootdomain);
}

void rq_attach_root(struct rq *rq, struct root_domain *rd)
{
	__ksc_rq_attach_root_impl(rq, rd);
}

void sched_get_rd(struct root_domain *rd)
{
	atomic_inc(&rd->refcount);
}

void sched_put_rd(struct root_domain *rd)
{
	if (!atomic_dec_and_test(&rd->refcount))
		return;

	call_rcu(&rd->rcu, free_rootdomain);
}

static int init_rootdomain(struct root_domain *rd)
{
	if (!zalloc_cpumask_var(&rd->span, GFP_KERNEL))
		goto out;
	if (!zalloc_cpumask_var(&rd->online, GFP_KERNEL))
		goto free_span;
	if (!zalloc_cpumask_var(&rd->dlo_mask, GFP_KERNEL))
		goto free_online;
	if (!zalloc_cpumask_var(&rd->rto_mask, GFP_KERNEL))
		goto free_dlo_mask;

#ifdef HAVE_RT_PUSH_IPI
	rd->rto_cpu = -1;
	raw_spin_lock_init(&rd->rto_lock);
	init_irq_work(&rd->rto_push_work, rto_push_irq_work_func);
	rd->rto_push_work.node.u_flags = IRQ_WORK_HARD_IRQ;
#endif

	rd->visit_cookie = 0;
	init_dl_bw(&rd->dl_bw);
	if (cpudl_init(&rd->cpudl) != 0)
		goto free_rto_mask;

	if (cpupri_init(&rd->cpupri) != 0)
		goto free_cpudl;
	return 0;

free_cpudl:
	cpudl_cleanup(&rd->cpudl);
free_rto_mask:
	free_cpumask_var(rd->rto_mask);
free_dlo_mask:
	free_cpumask_var(rd->dlo_mask);
free_online:
	free_cpumask_var(rd->online);
free_span:
	free_cpumask_var(rd->span);
out:
	return -ENOMEM;
}

/*
 * By default the system creates a single root-domain with all CPUs as
 * members (mimicking the global state we have today).
 */
struct root_domain def_root_domain;

void __init init_defrootdomain(void)
{
	init_rootdomain(&def_root_domain);

	atomic_set(&def_root_domain.refcount, 1);
}

__unsafe static struct root_domain *__safec_nullable alloc_rootdomain(void)
{
	struct root_domain *rd;

	rd = kzalloc_obj(*rd);
	if (!rd)
		return 0;

	if (init_rootdomain(rd) != 0) {
		kfree(rd);
		return 0;
	}

	return rd;
}

__unsafe static inline struct sched_group *__safec_nullable
safec_free_sg_step(struct sched_group *cur, int free_sgc, uintptr_t first_addr)
{
	struct sched_group *__safec_nullable tmp = cur->next;
	struct sched_group_capacity *__safec_nullable sgc = cur->sgc;

	if (free_sgc && sgc && atomic_dec_and_test(&sgc->ref))
		kfree(sgc);

	if (atomic_dec_and_test(&cur->ref))
		kfree(cur);
	if (!tmp || (uintptr_t)tmp == first_addr)
		return NULL;
	return tmp;
}

static void free_sched_groups(struct sched_group *__safec_nullable sg, int free_sgc)
{
	struct sched_group *__safec_nullable cur;
	uintptr_t first_addr;

	if (!sg)
		return;

	first_addr = safec_sg_addr(sg);
	cur = sg;
	while (cur)
		cur = safec_free_sg_step(cur, free_sgc, first_addr);
}

static void free_sched_domain_shared(struct sched_domain_shared *__safec_nullable sds)
{
	if (sds && atomic_dec_and_test(&sds->ref))
		kfree(sds);
}

__unsafe static inline void safec_kfree_sd(struct sched_domain *sd)
{
	kfree(sd);
}

__unsafe static void destroy_sched_domain(struct sched_domain *sd)
{
	/*
	 * A normal sched domain may have multiple group references, an
	 * overlapping domain, having private groups, only one.  Iterate,
	 * dropping group/capacity references, freeing where none remain.
	 */
	free_sched_groups(safec_sd_groups(sd), 1);
	free_sched_domain_shared(safec_sd_shared(sd));

#ifdef CONFIG_SCHED_CACHE
	/* only the bottom sd has llc_counts array */
	kfree(sd->llc_counts);
#endif
	safec_kfree_sd(sd);
}

__unsafe static void destroy_sched_domains_rcu(struct rcu_head *rcu)
{
	struct sched_domain *__safec_nullable sd =
		container_of(rcu, struct sched_domain, rcu);

	while (sd) {
		struct sched_domain *__safec_nullable parent = sd->parent;
		destroy_sched_domain(sd);
		sd = parent;
	}
}

static void destroy_sched_domains(struct sched_domain *__safec_nullable sd)
{
	if (sd) {
		__unsafe {
			call_rcu(&sd->rcu, destroy_sched_domains_rcu);
		}
	}
}

/*
 * Keep a special pointer to the highest sched_domain that has SD_SHARE_LLC set
 * (Last Level Cache Domain) for this allows us to avoid some pointer chasing
 * select_idle_sibling().
 *
 * Also keep a unique ID per domain (we use the first CPU number in the cpumask
 * of the domain), this allows us to quickly tell if two CPUs are in the same
 * cache domain, see cpus_share_cache().
 */
#ifdef __SAFE_C__
__unsafe DEFINE_PER_CPU(struct safec_sd_box, __safec_sd_llc_box);
DEFINE_PER_CPU(int, sd_llc_size);
DEFINE_PER_CPU(int, sd_llc_id) = -1;
DEFINE_PER_CPU(int, sd_share_id);
__unsafe DEFINE_PER_CPU(struct safec_sds_box, __safec_sd_llc_shared_box);
__unsafe DEFINE_PER_CPU(struct safec_sds_box, __safec_sd_balance_shared_box);
__unsafe DEFINE_PER_CPU(struct safec_sd_box, __safec_sd_numa_box);
__unsafe DEFINE_PER_CPU(struct safec_sd_box, __safec_sd_asym_packing_box);
__unsafe DEFINE_PER_CPU(struct safec_sd_box, __safec_sd_asym_cpucapacity_box);
__unsafe __asm__(".globl sd_llc\n\t.set sd_llc, __safec_sd_llc_box");
__unsafe __asm__(".globl sd_llc_shared\n\t.set sd_llc_shared, __safec_sd_llc_shared_box");
__unsafe __asm__(".globl sd_balance_shared\n\t.set sd_balance_shared, __safec_sd_balance_shared_box");
__unsafe __asm__(".globl sd_numa\n\t.set sd_numa, __safec_sd_numa_box");
__unsafe __asm__(".globl sd_asym_packing\n\t.set sd_asym_packing, __safec_sd_asym_packing_box");
__unsafe __asm__(".globl sd_asym_cpucapacity\n\t.set sd_asym_cpucapacity, __safec_sd_asym_cpucapacity_box");
#else
DEFINE_PER_CPU(struct sched_domain __rcu *, sd_llc);
DEFINE_PER_CPU(int, sd_llc_size);
DEFINE_PER_CPU(int, sd_llc_id) = -1;
DEFINE_PER_CPU(int, sd_share_id);
DEFINE_PER_CPU(struct sched_domain_shared __rcu *, sd_llc_shared);
DEFINE_PER_CPU(struct sched_domain_shared __rcu *, sd_balance_shared);
DEFINE_PER_CPU(struct sched_domain __rcu *, sd_numa);
DEFINE_PER_CPU(struct sched_domain __rcu *, sd_asym_packing);
DEFINE_PER_CPU(struct sched_domain __rcu *, sd_asym_cpucapacity);
#endif

DEFINE_STATIC_KEY_FALSE(sched_asym_cpucapacity);
DEFINE_STATIC_KEY_FALSE(sched_cluster_active);

__unsafe static __always_inline int safec_sd_llc_id_get(int cpu)
{
	return per_cpu(sd_llc_id, cpu);
}

__unsafe static __always_inline void safec_sd_llc_id_set(int cpu, int lid)
{
	per_cpu(sd_llc_id, cpu) = lid;
}

__unsafe static __always_inline bool safec_has_sd_asym_cpucapacity(int cpu)
{
	return !!rcu_access_pointer(safec_per_cpu_sd(sd_asym_cpucapacity, cpu));
}

__unsafe static inline void
safec_publish_top_cache_domain(int cpu, int size, int id,
			       struct sched_domain *__safec_nullable llc,
			       struct sched_domain_shared *__safec_nullable llc_shared,
			       struct sched_domain *__safec_nullable numa,
			       struct sched_domain *__safec_nullable asym_packing,
			       struct sched_domain *__safec_nullable asym_cpucapacity,
			       struct sched_domain_shared *__safec_nullable balance_shared)
{
	rcu_assign_pointer(safec_per_cpu_sd(sd_llc, cpu), llc);
	per_cpu(sd_llc_size, cpu) = size;
	rcu_assign_pointer(safec_per_cpu_sd(sd_llc_shared, cpu), llc_shared);
	per_cpu(sd_share_id, cpu) = id;
	rcu_assign_pointer(safec_per_cpu_sd(sd_numa, cpu), numa);
	rcu_assign_pointer(safec_per_cpu_sd(sd_asym_packing, cpu), asym_packing);
	rcu_assign_pointer(safec_per_cpu_sd(sd_asym_cpucapacity, cpu), asym_cpucapacity);
	rcu_assign_pointer(safec_per_cpu_sd(sd_balance_shared, cpu), balance_shared);
}

static void update_top_cache_domain(int cpu)
{
	struct rq *rq = cpu_rq(cpu);
	struct sched_domain_shared *__safec_nullable llc_sds = NULL;
	struct sched_domain_shared *__safec_nullable bal_sds;
	struct sched_domain *__safec_nullable sd_llc_dom;
	struct sched_domain *__safec_nullable sd_cls;
	struct sched_domain *__safec_nullable sd_n;
	struct sched_domain *__safec_nullable sd_ap;
	struct sched_domain *__safec_nullable sd_ac;
	int id = cpu;
	int size = 1;

	sd_llc_dom = safec_highest_flag_domain_rq(rq, SD_SHARE_LLC);
	if (sd_llc_dom) {
		struct cpumask *span = safec_sd_span(sd_llc_dom);
		struct sched_domain_shared *__safec_nullable sh =
			safec_sd_shared(sd_llc_dom);

		id = cpumask_first(span);
		size = cpumask_weight(span);

		/* If sd_llc exists, sd_llc_shared should exist too. */
		WARN_ON_ONCE(!sh);
		llc_sds = sh;
	}
	bal_sds = llc_sds;

	sd_cls = safec_lowest_flag_domain_rq(rq, SD_CLUSTER);
	if (sd_cls)
		id = cpumask_first(safec_sd_span(sd_cls));

	sd_n = safec_lowest_flag_domain_rq(rq, SD_NUMA);
	sd_ap = safec_highest_flag_domain_rq(rq, SD_ASYM_PACKING);
	sd_ac = safec_lowest_flag_domain_rq(rq, SD_ASYM_CPUCAPACITY_FULL);
	/*
	 * The shared object is attached to sd_asym_cpucapacity only when the
	 * asym domain is non-overlapping (i.e., not built from SD_NUMA).
	 * On overlapping (NUMA) asym domains we fall back to letting the
	 * SD_SHARE_LLC path own the shared object, so sd->shared may be NULL
	 * here.
	 */
	if (sd_ac) {
		struct sched_domain_shared *__safec_nullable sh =
			safec_sd_shared(sd_ac);

		if (sh)
			bal_sds = sh;
	}

	/*
	 * This assignment should be placed after the sd_llc_id as
	 * we want this id equals to cluster id on cluster machines
	 * but equals to LLC id on non-Cluster machines.
	 */
	safec_publish_top_cache_domain(cpu, size, id, sd_llc_dom, llc_sds,
				       sd_n, sd_ap, sd_ac, bal_sds);
}

/*
 * Attach the domain 'sd' to 'cpu' as its base domain. Callers must
 * hold the hotplug lock.
 */
__unsafe static __always_inline void
safec_sd_collapse_parent(struct sched_domain *tmp)
{
	struct sched_domain *__safec_nullable parent = safec_sd_parent(tmp);
	struct sched_domain *__safec_nullable gp;
	struct sched_domain_shared *__safec_nullable p_shared;

	if (!parent)
		return;
	gp = safec_sd_parent(parent);
	safec_sd_set_parent(tmp, gp);

	/* Pick reference to parent->shared. */
	p_shared = safec_sd_shared(parent);
	if (p_shared) {
		/*
		 * It is safe to free a sd->shared that has not been published
		 * yet. If a sd->shared was published, the refcount will end up
		 * being non-zero and it will not be freed here.
		 */
		free_sched_domain_shared(safec_sd_shared(tmp));
		safec_sd_set_shared(tmp, p_shared);
		safec_sd_set_shared(parent, NULL);
	}

	if (gp) {
		struct sched_group *__safec_nullable gpg = safec_sd_groups(gp);

		safec_sd_set_child(gp, tmp);
		if (gpg)
			gpg->flags = tmp->flags;
	}

	/*
	 * Transfer SD_PREFER_SIBLING down in case of a degenerate parent; the
	 * spans match for this so the property transfers.
	 */
	if (parent->flags & SD_PREFER_SIBLING)
		tmp->flags |= SD_PREFER_SIBLING;
	destroy_sched_domain(parent);
}

__unsafe static __always_inline struct sched_domain *__safec_nullable
safec_sd_drop_degenerate_head(struct sched_domain *tmp)
{
	struct sched_domain *__safec_nullable p = safec_sd_parent(tmp);

	if (p) {
		struct sched_group *__safec_nullable sg = safec_sd_groups(p);

#ifdef CONFIG_SCHED_CACHE
		/* move buffer to parent as child is being destroyed */
		p->llc_counts = tmp->llc_counts;
		p->llc_max = tmp->llc_max;
		p->llc_bytes = tmp->llc_bytes;
		/* make sure destroy_sched_domain() does not free it */
		tmp->llc_counts = NULL;
		tmp->llc_max = 0;
		tmp->llc_bytes = 0;
#endif
		/*
		 * sched groups hold the flags of the child sched domain for
		 * convenience. Clear such flags since the child is being
		 * destroyed.
		 */
		if (sg) {
			struct sched_group *first = sg;

			do {
				sg->flags = 0;
			} while (sg != first);
		}

		safec_sd_set_child(p, NULL);
	}

	destroy_sched_domain(tmp);
	return p;
}

static void
cpu_attach_domain(struct sched_domain *__safec_nullable sd,
		  struct root_domain *rd, int cpu)
	_Requires(&safec_sched_domains_lock)
{
	struct rq *rq = cpu_rq(cpu);
	struct sched_domain *__safec_nullable tmp;

	/* Remove the sched domains which do not contribute to scheduling. */
	for (tmp = sd; tmp; ) {
		struct sched_domain *__safec_nullable parent = safec_sd_parent(tmp);
		if (!parent)
			break;

		if (sd_parent_degenerate(tmp, parent)) {
			safec_sd_collapse_parent(tmp);
		} else
			tmp = safec_sd_parent(tmp);
	}

	if (sd && sd_degenerate(sd))
		sd = safec_sd_drop_degenerate_head(sd);

	sched_domain_debug(sd, cpu);

	rq_attach_root(rq, rd);
	tmp = safec_rq_sd(rq);
	safec_rq_set_sd(rq, sd);
	dirty_sched_domain_sysctl(cpu);
	destroy_sched_domains(tmp);

	update_top_cache_domain(cpu);
}

#ifdef __SAFE_C__
struct s_data {
	void *_Unchecked __safec_nullable sds;
	void *_Unchecked __safec_nullable sd;
	struct root_domain *_Unchecked __safec_nullable rd;
};

static __always_inline bool __s_data_has_sds(const struct s_data *d)
{
	return !!d->sds;
}

static __always_inline bool __s_data_has_sd(const struct s_data *d)
{
	return !!d->sd;
}

static __always_inline bool __s_data_has_rd(const struct s_data *d)
{
	return !!d->rd;
}

__unsafe static __always_inline struct root_domain *__s_data_rd(struct s_data *d)
{
	return __unsafe_forge_single(struct root_domain *, d->rd);
}

__unsafe static __always_inline void __s_data_zero(struct s_data *d)
{
	memset(d, 0, sizeof(*d));
}

__unsafe static __always_inline bool __s_data_alloc_sds(struct s_data *d)
{
	d->sds = __unsafe_forge_single(void *_Unchecked __safec_nullable,
				       alloc_percpu(struct sched_domain_shared *));
	return !!d->sds;
}

__unsafe static __always_inline bool __s_data_alloc_sd(struct s_data *d)
{
	d->sd = __unsafe_forge_single(void *_Unchecked __safec_nullable,
				      alloc_percpu(struct sched_domain *));
	return !!d->sd;
}

__unsafe static __always_inline bool __s_data_alloc_rd(struct s_data *d)
{
	d->rd = __unsafe_forge_single(struct root_domain *_Unchecked __safec_nullable,
				      alloc_rootdomain());
	return !!d->rd;
}

static __always_inline void __s_data_free_rd(struct s_data *d)
{
	__unsafe {
		if (d->rd && !atomic_read(&d->rd->refcount))
			free_rootdomain(&d->rd->rcu);
	}
}

__unsafe static __always_inline void __s_data_free_sds(struct s_data *d)
{
	free_percpu((struct sched_domain_shared *__percpu *)d->sds);
	d->sds = NULL;
}

__unsafe static __always_inline void __s_data_free_sd(struct s_data *d)
{
	free_percpu((struct sched_domain *__percpu *)d->sd);
	d->sd = NULL;
}

__unsafe static __always_inline struct sched_domain_shared *__safec_nullable
__s_data_sds_get(const struct s_data *d, int cpu)
{
	struct sched_domain_shared *__percpu *p = __unsafe_forge_single(
		struct sched_domain_shared *__percpu *, d->sds);
	return __unsafe_forge_single(struct sched_domain_shared *__safec_nullable,
				     *per_cpu_ptr(p, cpu));
}

__unsafe static __always_inline void
__s_data_sds_set(struct s_data *d, int cpu,
		 struct sched_domain_shared *__safec_nullable val)
{
	struct sched_domain_shared *__percpu *p = __unsafe_forge_single(
		struct sched_domain_shared *__percpu *, d->sds);
	*per_cpu_ptr(p, cpu) = __unsafe_forge_single(
		struct sched_domain_shared *__safec_nullable, val);
}

__unsafe static __always_inline struct sched_domain *__safec_nullable
__s_data_sd_get(const struct s_data *d, int cpu)
{
	struct sched_domain *__percpu *p = __unsafe_forge_single(
		struct sched_domain *__percpu *, d->sd);
	return __unsafe_forge_single(struct sched_domain *__safec_nullable,
				     *per_cpu_ptr(p, cpu));
}

__unsafe static __always_inline void
__s_data_sd_set(struct s_data *d, int cpu,
		struct sched_domain *__safec_nullable val)
{
	struct sched_domain *__percpu *p = __unsafe_forge_single(
		struct sched_domain *__percpu *, d->sd);
	*per_cpu_ptr(p, cpu) = __unsafe_forge_single(
		struct sched_domain *__safec_nullable, val);
}
#else
struct s_data {
	struct sched_domain_shared *__safec_nullable __percpu *__safec_nullable sds;
	struct sched_domain *__safec_nullable __percpu *__safec_nullable sd;
	struct root_domain *__safec_nullable rd;
};
#define __s_data_has_sds(d)		(!!(d)->sds)
#define __s_data_has_sd(d)		(!!(d)->sd)
#define __s_data_has_rd(d)		(!!(d)->rd)
#define __s_data_rd(d)			((d)->rd)
#define __s_data_zero(d)		memset((d), 0, sizeof(*(d)))
#define __s_data_alloc_sds(d)		(!!((d)->sds = alloc_percpu(struct sched_domain_shared *)))
#define __s_data_alloc_sd(d)		(!!((d)->sd = alloc_percpu(struct sched_domain *)))
#define __s_data_alloc_rd(d)		(!!((d)->rd = alloc_rootdomain()))
#define __s_data_free_rd(d)		do { if ((d)->rd && !atomic_read(&(d)->rd->refcount)) free_rootdomain(&(d)->rd->rcu); } while (0)
#define __s_data_free_sds(d)		do { sched_free_percpu((d)->sds); (d)->sds = NULL; } while (0)
#define __s_data_free_sd(d)		do { sched_free_percpu((d)->sd); (d)->sd = NULL; } while (0)
#define __s_data_sds_get(d, cpu)	(*per_cpu_ptr((d)->sds, (cpu)))
#define __s_data_sds_set(d, cpu, v)	(*per_cpu_ptr((d)->sds, (cpu)) = (v))
#define __s_data_sd_get(d, cpu)		(*per_cpu_ptr((d)->sd, (cpu)))
#define __s_data_sd_set(d, cpu, v)	(*per_cpu_ptr((d)->sd, (cpu)) = (v))
#endif

enum s_alloc {
	sa_rootdomain,
	sa_sd,
	sa_sd_shared,
	sa_sd_storage,
	sa_none,
};

#ifdef CONFIG_SCHED_CACHE
/* hardware support for cache aware scheduling */
DEFINE_STATIC_KEY_FALSE(sched_cache_present);
/*
 * Indicator of whether cache aware scheduling
 * is active, used by the scheduler.
 */
DEFINE_STATIC_KEY_FALSE(sched_cache_active);
/* user wants cache aware scheduling [0 or 1] */
int sysctl_sched_cache_user = 1;

/*
 * Get the effective LLC size in bytes that @cpu's bottom sched_domain
 * can use. A CPU within a cpuset partition can only use a proportion
 * of the physical LLC, scaled by the ratio of the partition's span
 * weight to the hardware LLC sharing weight. @sd should be the
 * topmost domain with SD_SHARE_LLC.
 *
 * Returns 0 if cacheinfo is not yet populated. This happens during
 * early boot when build_sched_domains() runs before the generic
 * cacheinfo framework has been initialized (cacheinfo_cpu_online()
 * is a device_initcall cpuhp callback). In that case,
 * cacheinfo_cpu_online() will later call sched_update_llc_bytes()
 * to fill in the bottom domain's llc_bytes once the cache attributes
 * are available.
 */
__unsafe static unsigned long get_effective_llc_bytes(int cpu,
					     struct sched_domain *sd)
{
	struct cacheinfo *ci;
	unsigned int hw_weight;

	ci = get_cpu_cacheinfo_llc(cpu);
	if (!ci)
		return 0;

	hw_weight = cpumask_weight(&ci->shared_cpu_map);
	if (!hw_weight)
		return 0;

	return div_u64((u64)ci->size * sd->span_weight, hw_weight);
}

__unsafe static __always_inline void
safec_assign_llc_counts(struct sched_domain *sd, unsigned int *p, int max_cnt)
{
	sd->llc_max = max_cnt;
	sd->llc_counts = __unsafe_forge_bidi_indexable(unsigned int *, p,
						       max_cnt * sizeof(unsigned int));
}

__unsafe static __always_inline unsigned int *__safec_nullable
safec_kcalloc_uint_node(size_t n, gfp_t flags, int node)
{
	return kcalloc_node(n, sizeof(unsigned int), flags, node);
}

__unsafe static bool alloc_sd_llc(const struct cpumask *cpu_map,
			 struct s_data *d)
{
	struct sched_domain *sd, *top_llc, *parent;
	unsigned int *p;
	int i;

	for_each_cpu(i, cpu_map) {
		sd = __s_data_sd_get(d, i);
		if (!sd)
			goto err;

		p = safec_kcalloc_uint_node(max_lid + 1, GFP_KERNEL, cpu_to_node(i));
		if (!p)
			goto err;

		top_llc = sd;
		/*
		 * Find the topmost SD_SHARE_LLC domain.
		 * Not yet attached to the CPU, so per_cpu(sd_llc, i)
		 * can not be used.
		 */
		while ((parent = rcu_dereference_protected(top_llc->parent, true)) &&
		       (parent->flags & SD_SHARE_LLC))
			top_llc = parent;

		if (top_llc->flags & SD_SHARE_LLC) {
			safec_assign_llc_counts(sd, p, max_lid + 1);
			sd->llc_bytes = get_effective_llc_bytes(i, top_llc);
		} else {
			/* avoid memory leak */
			kfree(p);
		}
	}

	return true;
err:
	for_each_cpu(i, cpu_map) {
		sd = __s_data_sd_get(d, i);
		if (sd) {
			kfree(sd->llc_counts);
			sd->llc_counts = NULL;
			sd->llc_max = 0;
			sd->llc_bytes = 0;
		}
	}

	return false;
}

/*
 * Enable/disable cache aware scheduling according to
 * user input and the presence of hardware support.
 */
static void _sched_cache_active_set(void)
{
	lockdep_assert_cpus_held();
	lockdep_assert_held(&sched_domains_mutex);

	/* hardware does not support */
	if (!static_branch_likely(&sched_cache_present)) {
		static_branch_disable_cpuslocked(&sched_cache_active);
		if (sched_debug())
			pr_info("%s: cache aware scheduling not supported on this platform\n", __func__);
		return;
	}

	/*
	 * user wants it or not ?
	 * TBD: read before writing the static key.
	 * It is not in the critical path, leave as-is
	 * for now.
	 */
	if (sysctl_sched_cache_user) {
		static_branch_enable_cpuslocked(&sched_cache_active);
		if (sched_debug())
			pr_info("%s: enabling cache aware scheduling\n", __func__);
	} else {
		static_branch_disable_cpuslocked(&sched_cache_active);
		if (sched_debug())
			pr_info("%s: disabling cache aware scheduling\n", __func__);
	}
}

/* used by debugfs */
void sched_cache_active_set(void)
{
	cpus_read_lock();
	sched_domains_mutex_lock();
	_sched_cache_active_set();
	sched_domains_mutex_unlock();
	cpus_read_unlock();
}

/*
 * Update the bottom sched_domain's llc_bytes for @cpus sharing a physical
 * LLC. Called from cacheinfo_cpu_online() or
 * cacheinfo_cpu_pre_down() with cpu hotplug lock held.
 *
 * Note: get_effective_llc_bytes() returns 0 on PowerPC.
 * thus cache aware scheduling is disabled on PowerPC for
 * now. PowerPC does not use the generic cacheinfo framework --
 * it has its own cacheinfo with a separate struct cache hierarchy
 * and does not populates the per-CPU struct cpu_cacheinfo array
 * that get_cpu_cacheinfo_llc() reads.
 */
__unsafe void sched_update_llc_bytes(const struct cpumask *cpus)
{
	struct sched_domain *sd, *sdp;
	unsigned int i;

	sched_domains_mutex_lock();

	/*
	 * ci->shared_cpu_map is built incrementally as CPUs come
	 * online, so the first CPU in an LLC initially sees
	 * hw_weight == 1 and computes an inflated llc_bytes in
	 * get_effective_llc_bytes().  Re-evaluating every LLC
	 * sibling on each online event corrects this once the full
	 * shared_cpu_map is known.
	 *
	 * The departing CPU's domains have already been detached when
	 * cacheinfo removes it. Use the surviving cache siblings instead.
	 * They may belong to different cpuset partitions, so use each CPU's
	 * own LLC domain to scale its share of the physical cache.
	 */
	for_each_cpu(i, cpus) {
		sdp = rcu_dereference_sched_domain(safec_per_cpu_sd(sd_llc, i));
		if (!sdp)
			continue;

		sd = rcu_dereference_sched_domain(cpu_rq(i)->sd);
		if (sd)
			sd->llc_bytes = get_effective_llc_bytes(i, sdp);
	}

	sched_domains_mutex_unlock();
}

static void sched_cache_set(bool has_multi_llcs)
{
	/*
	 * TBD: check before writing to it. sched domain rebuild
	 * is not in the critical path, leave as-is for now.
	 */
	if (has_multi_llcs)
		static_branch_enable_cpuslocked(&sched_cache_present);
	else
		static_branch_disable_cpuslocked(&sched_cache_present);

	_sched_cache_active_set();
}
#else
__unsafe static bool alloc_sd_llc(const struct cpumask *cpu_map,
			 struct s_data *d)
{
	return false;
}
static inline void sched_cache_set(bool has_multi_llcs) { }
#endif

/*
 * Return true if @sd belongs to an LLC group whose enclosing
 * partition spans more than one LLC. @sd must be the topmost
 * SD_SHARE_LLC domain.
 *
 * Any duplicated parent domains with the same span as @sd are
 * skipped: before cpu_attach_domain() degeneration these still
 * exist, after degeneration the loop is a no-op. This makes the
 * helper usable both during sched domain build and against an
 * already-attached domain tree.
 *
 * Note: For systems with a single LLC per node, cache-aware
 * scheduling is still enabled when multiple nodes exist.
 * However, NUMA balancing decisions take precedence over
 * cache-aware scheduling. Conversely, if there is only one
 * LLC per partition, cache-aware scheduling should be disabled.
 */
static bool sd_in_multi_llcs(struct sched_domain *sd)
{
	struct sched_domain *__safec_nullable sdp = safec_sd_parent(sd);

	/* it does not make sense to aggregate to 1 CPU */
	if (sd->span_weight == 1)
		return false;

	while (sdp && sdp->span_weight == sd->span_weight)
		sdp = safec_sd_parent(sdp);

	return !!sdp;
}

/*
 * Return the canonical balance CPU for this group, this is the first CPU
 * of this group that's also in the balance mask.
 *
 * The balance mask are all those CPUs that could actually end up at this
 * group. See build_balance_mask().
 *
 * Also see should_we_balance().
 */
int group_balance_cpu(struct sched_group *sg)
{
	return cpumask_first(group_balance_mask(sg));
}


/*
 * NUMA topology (first read the regular topology blurb below)
 *
 * Given a node-distance table, for example:
 *
 *   node   0   1   2   3
 *     0:  10  20  30  20
 *     1:  20  10  20  30
 *     2:  30  20  10  20
 *     3:  20  30  20  10
 *
 * which represents a 4 node ring topology like:
 *
 *   0 ----- 1
 *   |       |
 *   |       |
 *   |       |
 *   3 ----- 2
 *
 * We want to construct domains and groups to represent this. The way we go
 * about doing this is to build the domains on 'hops'. For each NUMA level we
 * construct the mask of all nodes reachable in @level hops.
 *
 * For the above NUMA topology that gives 3 levels:
 *
 * NUMA-2	0-3		0-3		0-3		0-3
 *  groups:	{0-1,3},{1-3}	{0-2},{0,2-3}	{1-3},{0-1,3}	{0,2-3},{0-2}
 *
 * NUMA-1	0-1,3		0-2		1-3		0,2-3
 *  groups:	{0},{1},{3}	{0},{1},{2}	{1},{2},{3}	{0},{2},{3}
 *
 * NUMA-0	0		1		2		3
 *
 *
 * As can be seen; things don't nicely line up as with the regular topology.
 * When we iterate a domain in child domain chunks some nodes can be
 * represented multiple times -- hence the "overlap" naming for this part of
 * the topology.
 *
 * In order to minimize this overlap, we only build enough groups to cover the
 * domain. For instance Node-0 NUMA-2 would only get groups: 0-1,3 and 1-3.
 *
 * Because:
 *
 *  - the first group of each domain is its child domain; this
 *    gets us the first 0-1,3
 *  - the only uncovered node is 2, who's child domain is 1-3.
 *
 * However, because of the overlap, computing a unique CPU for each group is
 * more complicated. Consider for instance the groups of NODE-1 NUMA-2, both
 * groups include the CPUs of Node-0, while those CPUs would not in fact ever
 * end up at those groups (they would end up in group: 0-1,3).
 *
 * To correct this we have to introduce the group balance mask. This mask
 * will contain those CPUs in the group that can reach this group given the
 * (child) domain tree.
 *
 * With this we can once again compute balance_cpu and sched_group_capacity
 * relations.
 *
 * XXX include words on how balance_cpu is unique and therefore can be
 * used for sched_group_capacity links.
 *
 *
 * Another 'interesting' topology is:
 *
 *   node   0   1   2   3
 *     0:  10  20  20  30
 *     1:  20  10  20  20
 *     2:  20  20  10  20
 *     3:  30  20  20  10
 *
 * Which looks a little like:
 *
 *   0 ----- 1
 *   |     / |
 *   |   /   |
 *   | /     |
 *   2 ----- 3
 *
 * This topology is asymmetric, nodes 1,2 are fully connected, but nodes 0,3
 * are not.
 *
 * This leads to a few particularly weird cases where the sched_domain's are
 * not of the same number for each CPU. Consider:
 *
 * NUMA-2	0-3						0-3
 *  groups:	{0-2},{1-3}					{1-3},{0-2}
 *
 * NUMA-1	0-2		0-3		0-3		1-3
 *
 * NUMA-0	0		1		2		3
 *
 */


/*
 * Build the balance mask; it contains only those CPUs that can arrive at this
 * group and should be considered to continue balancing.
 *
 * We do this during the group creation pass, therefore the group information
 * isn't complete yet, however since each group represents a (child) domain we
 * can fully construct this using the sched_domain bits (which are already
 * complete).
 */
static void
build_balance_mask(struct sched_domain *sd, struct sched_group *sg, struct cpumask *mask)
{
	const struct cpumask *sg_span = sched_group_span(sg);
	sched_sdd_ptr_t sdd = sched_sd_get_sdd(sd);
	struct sched_domain *__safec_nullable sibling;
	int i;

	cpumask_clear(mask);

	for_each_cpu(i, sg_span) {
		struct sched_domain *__safec_nullable child;

		sibling = safec_sdd_sd(sdd, i);

		/*
		 * Can happen in the asymmetric case, where these siblings are
		 * unused. The mask will not be empty because those CPUs that
		 * do have the top domain _should_ span the domain.
		 */
		if (!sibling)
			continue;
		child = safec_sd_child(sibling);
		if (!child)
			continue;

		/* If we would not end up here, we can't continue from here */
		if (!cpumask_equal(sg_span, safec_sd_span(child)))
			continue;

		cpumask_set_cpu(i, mask);
	}

	/* We must not have empty masks here */
	WARN_ON_ONCE(cpumask_empty(mask));
}

__unsafe static inline struct sched_group *_Owned __safec_nullable
safec_alloc_sched_group_owned(int node)
{
	return kzalloc_node(sizeof(struct sched_group) + cpumask_size(),
			    GFP_KERNEL, node);
}

/*
 * XXX: This creates per-node group entries; since the load-balancer will
 * immediately access remote memory to construct this group's load-balance
 * statistics having the groups node local is of dubious benefit.
 */
static struct sched_group *_Owned __safec_nullable
build_group_from_child_sched_domain(struct sched_domain *sd, int cpu)
{
	struct sched_group *_Owned __safec_nullable sg;
	struct sched_domain *__safec_nullable child;
	struct cpumask *sg_span;

	sg = safec_alloc_sched_group_owned(cpu_to_node(cpu));

	if (!sg)
		return 0;

	sg_span = sched_group_span(sg);
	child = safec_sd_child(sd);
	if (child) {
		cpumask_copy(sg_span, safec_sd_span(child));
		sg->flags = child->flags;
	} else {
		cpumask_copy(sg_span, safec_sd_span(sd));
	}

	atomic_inc(&sg->ref);
	return sg;
}

static void init_overlap_sched_group(struct sched_domain *sd,
				     struct sched_group *sg)
	_Requires(&safec_sched_domains_lock)
{
	sched_sdd_ptr_t sdd;
	struct sched_group_capacity *__safec_nullable sgc;
	struct cpumask *sg_span;
	int cpu;

	build_balance_mask(sd, sg, sched_domains_tmpmask2);
	cpu = cpumask_first(sched_domains_tmpmask2);

	sdd = sched_sd_get_sdd(sd);
	sgc = safec_sdd_sgc(sdd, cpu);
	if (!sgc) {
		WARN_ON_ONCE(1);
		return;
	}
	safec_sg_set_sgc(sg, sgc);
	if (atomic_inc_return(&sgc->ref) == 1)
		cpumask_copy(group_balance_mask(sg), sched_domains_tmpmask2);
	else
		WARN_ON_ONCE(!cpumask_equal(group_balance_mask(sg),
					     sched_domains_tmpmask2));

	/*
	 * Initialize sgc->capacity such that even if we mess up the
	 * domains and no possible iteration will get us here, we won't
	 * die on a /0 trap.
	 */
	sg_span = sched_group_span(sg);
	sgc->capacity = SCHED_CAPACITY_SCALE * cpumask_weight(sg_span);
	sgc->min_capacity = SCHED_CAPACITY_SCALE;
	sgc->max_capacity = SCHED_CAPACITY_SCALE;
}

static struct sched_domain *
find_descended_sibling(struct sched_domain *sibling, struct sched_domain *sd)
{
	struct sched_domain *__safec_nullable child;

	/*
	 * The proper descendant would be the one whose child won't span out
	 * of sd
	 */
	while ((child = safec_sd_child(sibling)) &&
	       !cpumask_subset(safec_sd_span(child),
			       safec_sd_span(sd)))
		sibling = child;

	/*
	 * As we are referencing sgc across different topology level, we need
	 * to go down to skip those sched_domains which don't contribute to
	 * scheduling because they will be degenerated in cpu_attach_domain
	 */
	while ((child = safec_sd_child(sibling)) &&
	       cpumask_equal(safec_sd_span_const(child),
			     safec_sd_span_const(sibling)))
		sibling = child;

	return sibling;
}

__unsafe static __always_inline struct sched_domain *
__ksc_find_descended_sibling(const struct sched_domain *sibling,
			       const struct sched_domain *sd)
{
	return find_descended_sibling((struct sched_domain *)sibling,
				      (struct sched_domain *)sd);
}

static int
build_overlap_sched_groups(struct sched_domain *sd, int cpu)
	_Requires(&safec_sched_domains_lock)
{
	struct safec_sg_ring ring = {};
	sched_sdd_ptr_t sdd = sched_sd_get_sdd(sd);
	struct sched_domain *__safec_nullable sibling;
	int i;

	cpumask_clear(sched_domains_tmpmask);

	for (i = find_next_bit_wrap(cpumask_bits(safec_sd_span_const(sd)),
				    small_cpumask_bits, cpu);
	     i < small_cpumask_bits;
	     i = __for_each_wrap(cpumask_bits(safec_sd_span_const(sd)),
				 small_cpumask_bits, cpu, i + 1)) {
		struct sched_domain *__safec_nullable s_child;
		struct sched_domain *cur_sib;
		struct sched_group *_Owned __safec_nullable sg;
		struct cpumask *sg_span;

		if (cpumask_test_cpu(i, sched_domains_tmpmask))
			continue;

		sibling = safec_sdd_sd(sdd, i);
		if (!sibling)
			continue;

		/*
		 * Asymmetric node setups can result in situations where the
		 * domain tree is of unequal depth, make sure to skip domains
		 * that already cover the entire range.
		 *
		 * In that case build_sched_domains() will have terminated the
		 * iteration early and our sibling sd spans will be empty.
		 * Domains should always include the CPU they're built on, so
		 * check that.
		 */
		if (!cpumask_test_cpu(i, safec_sd_span_const(sibling)))
			continue;

		cur_sib = sibling;
		s_child = safec_sd_child(cur_sib);
		if (s_child &&
		    !cpumask_subset(safec_sd_span_const(s_child),
				    safec_sd_span_const(sd)))
			cur_sib = __ksc_find_descended_sibling(cur_sib, sd);

		sg = build_group_from_child_sched_domain(cur_sib, cpu);
		if (!sg)
			goto fail;

		sg_span = sched_group_span(sg);
		cpumask_or(sched_domains_tmpmask, sched_domains_tmpmask, sg_span);

		init_overlap_sched_group(cur_sib, sg);

		safec_sg_ring_push_owned(&ring, sg);
	}
	if (!safec_sg_ring_finish(sd, &ring))
		goto fail;

	return 0;

fail:
	free_sched_groups(safec_sg_ring_first(&ring), 0);

	return -ENOMEM;
}


/*
 * Package topology (also see the load-balance blurb in fair.c)
 *
 * The scheduler builds a tree structure to represent a number of important
 * topology features. By default (default_topology[]) these include:
 *
 *  - Simultaneous multithreading (SMT)
 *  - Multi-Core Cache (MC)
 *  - Package (PKG)
 *
 * Where the last one more or less denotes everything up to a NUMA node.
 *
 * The tree consists of 3 primary data structures:
 *
 *	sched_domain -> sched_group -> sched_group_capacity
 *	    ^ ^             ^ ^
 *          `-'             `-'
 *
 * The sched_domains are per-CPU and have a two way link (parent & child) and
 * denote the ever growing mask of CPUs belonging to that level of topology.
 *
 * Each sched_domain has a circular (double) linked list of sched_group's, each
 * denoting the domains of the level below (or individual CPUs in case of the
 * first domain level). The sched_group linked by a sched_domain includes the
 * CPU of that sched_domain [*].
 *
 * Take for instance a 2 threaded, 2 core, 2 cache cluster part:
 *
 * CPU   0   1   2   3   4   5   6   7
 *
 * PKG  [                             ]
 * MC   [             ] [             ]
 * SMT  [     ] [     ] [     ] [     ]
 *
 *  - or -
 *
 * PKG  0-7 0-7 0-7 0-7 0-7 0-7 0-7 0-7
 * MC	0-3 0-3 0-3 0-3 4-7 4-7 4-7 4-7
 * SMT  0-1 0-1 2-3 2-3 4-5 4-5 6-7 6-7
 *
 * CPU   0   1   2   3   4   5   6   7
 *
 * One way to think about it is: sched_domain moves you up and down among these
 * topology levels, while sched_group moves you sideways through it, at child
 * domain granularity.
 *
 * sched_group_capacity ensures each unique sched_group has shared storage.
 *
 * There are two related construction problems, both require a CPU that
 * uniquely identify each group (for a given domain):
 *
 *  - The first is the balance_cpu (see should_we_balance() and the
 *    load-balance blurb in fair.c); for each group we only want 1 CPU to
 *    continue balancing at a higher domain.
 *
 *  - The second is the sched_group_capacity; we want all identical groups
 *    to share a single sched_group_capacity.
 *
 * Since these topologies are exclusive by construction. That is, its
 * impossible for an SMT thread to belong to multiple cores, and cores to
 * be part of multiple caches. There is a very clear and unique location
 * for each CPU in the hierarchy.
 *
 * Therefore computing a unique CPU for each group is trivial (the iteration
 * mask is redundant and set all 1s; all CPUs in a group will end up at _that_
 * group), we can simply pick the first CPU in each group.
 *
 *
 * [*] in other words, the first group of each domain is its child domain.
 */

__unsafe static inline struct sched_group *__safec_nullable
safec_sdd_bind_group(struct sd_data *sdd, int cpu)
{
	struct sched_group *__safec_nullable sg = *per_cpu_ptr(sdd->sg, cpu);
	struct sched_group_capacity *__safec_nullable sgc = *per_cpu_ptr(sdd->sgc, cpu);

	if (!sg || !sgc)
		return NULL;
	sg->sgc = sgc;
	return sg;
}

static struct sched_group *__safec_nullable get_group(int cpu, struct sd_data *sdd)
{
	int orig_cpu = cpu;
	struct sched_domain *__safec_nullable sd = safec_sdd_sd(sdd, cpu);
	struct sched_domain *__safec_nullable child;
	struct sched_group_capacity *__safec_nullable sgc;
	struct sched_group *__safec_nullable sg;
	bool already_visited;
	bool has_child = false;

	if (!sd)
		return 0;

	child = safec_sd_child(sd);
	if (child) {
		has_child = true;
		cpu = cpumask_first(safec_sd_span_const(child));
	}

	sg = safec_sdd_bind_group(sdd, cpu);
	if (!sg)
		return 0;
	sgc = safec_sg_sgc(sg);
	if (!sgc)
		return 0;

	/* Increase refcounts for claim_allocations: */
	already_visited = atomic_inc_return(&sg->ref) > 1;
	/* sgc visits should follow a similar trend as sg */
	WARN_ON(already_visited != (atomic_inc_return(&sgc->ref) > 1));

	/* If we have already visited that group, it's already initialized. */
	if (already_visited)
		return sg;

	if (has_child) {
		struct cpumask *sg_span = sched_group_span(sg);
		struct sched_domain *__safec_nullable sd2 = safec_sdd_sd(sdd, orig_cpu);
		struct sched_domain *__safec_nullable child2 = sd2 ? safec_sd_child(sd2) : NULL;

		if (child2) {
			cpumask_copy(sg_span, safec_sd_span_const(child2));
			sg->flags = child2->flags;
			cpumask_copy(group_balance_mask(sg), safec_sg_span_const(sg));
		}
	} else {
		cpumask_set_cpu(cpu, sched_group_span(sg));
		cpumask_set_cpu(cpu, group_balance_mask(sg));
	}

	sgc = safec_sg_sgc(sg);
	if (!sgc)
		return 0;
	sgc->capacity = SCHED_CAPACITY_SCALE * cpumask_weight(safec_sg_span_const(sg));
	sgc->min_capacity = SCHED_CAPACITY_SCALE;
	sgc->max_capacity = SCHED_CAPACITY_SCALE;

	return sg;
}

/*
 * build_sched_groups will build a circular linked list of the groups
 * covered by the given span, will set each group's ->cpumask correctly,
 * and will initialize their ->sgc.
 *
 * Assumes the sched_domain tree is fully constructed
 */
static int
build_sched_groups(struct sched_domain *sd, int cpu)
	_Requires(&safec_sched_domains_lock)
{
	struct safec_sg_ring ring = {};
	sched_sdd_ptr_t sdd = sched_sd_get_sdd(sd);
	int i;

	lockdep_assert_held(&sched_domains_mutex);

	cpumask_clear(sched_domains_tmpmask);

	for (i = find_next_bit_wrap(cpumask_bits(safec_sd_span_const(sd)),
				    small_cpumask_bits, cpu);
	     i < small_cpumask_bits;
	     i = __for_each_wrap(cpumask_bits(safec_sd_span_const(sd)),
				 small_cpumask_bits, cpu, i + 1)) {
		struct sched_group *__safec_nullable sg;

		if (cpumask_test_cpu(i, sched_domains_tmpmask))
			continue;

		sg = get_group(i, sdd);
		if (!sg)
			continue;

		cpumask_or(sched_domains_tmpmask, sched_domains_tmpmask,
			   safec_sg_span_const(sg));

		safec_sg_ring_push(&ring, sg);
	}
	if (!safec_sg_ring_finish(sd, &ring)) {
		WARN_ON_ONCE(1);
		return -EINVAL;
	}

	return 0;
}

/*
 * Initialize sched groups cpu_capacity.
 *
 * cpu_capacity indicates the capacity of sched group, which is used while
 * distributing the load between different sched groups in a sched domain.
 * Typically cpu_capacity for all the groups in a sched domain will be same
 * unless there are asymmetries in the topology. If there are asymmetries,
 * group having more cpu_capacity will pickup more load compared to the
 * group having less cpu_capacity.
 */
static int safec_count_mask_cores(struct cpumask *mask)
{
	int cpu, cores = 0;

	for_each_cpu(cpu, mask) {
		cores++;
		cpumask_andnot(mask, mask, cpu_smt_mask(cpu));
	}
	return cores;
}

static void init_sched_groups_capacity(int cpu, struct sched_domain *sd)
	_Requires(&safec_sched_domains_lock)
{
	struct sched_group *__safec_nullable sg = safec_sd_groups(sd);
	struct sched_group *__safec_nullable bal_sg;
	uintptr_t first_addr;

	if (!sg) {
		WARN_ON(1);
		return;
	}
	first_addr = safec_sg_addr(sg);

	do {
		int group_cpu, max_cpu = -1;

		sg->group_weight = cpumask_weight(safec_sg_span_const(sg));

		cpumask_copy(sched_domains_tmpmask2, safec_sg_span_const(sg));
		sg->cores = safec_count_mask_cores(sched_domains_tmpmask2);

		if (!(sd->flags & SD_ASYM_PACKING))
			goto next;

		for_each_cpu(group_cpu, safec_sg_span_const(sg)) {
			if (max_cpu < 0)
				max_cpu = group_cpu;
			else if (sched_asym_prefer(group_cpu, max_cpu))
				max_cpu = group_cpu;
		}
		sg->asym_prefer_cpu = max_cpu;

next:
		sg = safec_sg_next(sg);
	} while (sg && safec_sg_addr(sg) != first_addr);

	bal_sg = safec_sd_groups(sd);
	if (!bal_sg || cpu != group_balance_cpu(bal_sg))
		return;

	update_group_capacity(sd, cpu);
}

/* Update the "asym_prefer_cpu" when arch_asym_cpu_priority() changes. */
void sched_update_asym_prefer_cpu(int cpu, int old_prio, int new_prio)
{
	int asym_prefer_cpu = cpu;
	struct sched_domain *__safec_nullable sd;

	rcu_read_lock();

	for (sd = safec_rq_deref_sd(cpu_rq(cpu)); sd; sd = safec_sd_parent(sd)) {
		struct sched_group *__safec_nullable sg;
		int group_cpu;

		if (!(sd->flags & SD_ASYM_PACKING))
			continue;

		/*
		 * Groups of overlapping domain are replicated per NUMA
		 * node and will require updating "asym_prefer_cpu" on
		 * each local copy.
		 *
		 * If you are hitting this warning, consider moving
		 * "sg->asym_prefer_cpu" to "sg->sgc->asym_prefer_cpu"
		 * which is shared by all the overlapping groups.
		 */
		WARN_ON_ONCE(sd->flags & SD_NUMA);

		sg = safec_sd_groups(sd);
		if (!sg)
			continue;
		if (cpu != sg->asym_prefer_cpu) {
			/*
			 * Since the parent is a superset of the current group,
			 * if the cpu is not the "asym_prefer_cpu" at the
			 * current level, it cannot be the preferred CPU at a
			 * higher levels either.
			 */
			if (!sched_asym_prefer(cpu, sg->asym_prefer_cpu)) {
				rcu_read_unlock();
				return;
			}

			safec_sg_set_asym_prefer_cpu(sg, cpu);
			continue;
		}

		/* Ranking has improved; CPU is still the preferred one. */
		if (new_prio >= old_prio)
			continue;

		for_each_cpu(group_cpu, safec_sg_span_const(sg)) {
			if (sched_asym_prefer(group_cpu, asym_prefer_cpu))
				asym_prefer_cpu = group_cpu;
		}

		safec_sg_set_asym_prefer_cpu(sg, asym_prefer_cpu);
	}

	rcu_read_unlock();
}

/*
 * Set of available CPUs grouped by their corresponding capacities
 * Each list entry contains a CPU mask reflecting CPUs that share the same
 * capacity.
 * The lifespan of data is unlimited.
 */
LIST_HEAD(asym_cap_list);

/*
 * Verify whether there is any CPU capacity asymmetry in a given sched domain.
 * Provides sd_flags reflecting the asymmetry scope.
 */
__unsafe static inline int
asym_cpu_capacity_classify(const struct cpumask *sd_span,
			   const struct cpumask *cpu_map)
{
	struct asym_cap_data *entry;
	int count = 0, miss = 0;

	/*
	 * Count how many unique CPU capacities this domain spans across
	 * (compare sched_domain CPUs mask with ones representing  available
	 * CPUs capacities). Take into account CPUs that might be offline:
	 * skip those.
	 */
	list_for_each_entry(entry, &asym_cap_list, link) {
		if (cpumask_intersects(sd_span, cpu_capacity_span(entry)))
			++count;
		else if (cpumask_intersects(cpu_map, cpu_capacity_span(entry)))
			++miss;
	}

	WARN_ON_ONCE(!count && !list_empty(&asym_cap_list));

	/* No asymmetry detected */
	if (count < 2)
		return 0;
	/* Some of the available CPU capacity values have not been detected */
	if (miss)
		return SD_ASYM_CPUCAPACITY;

	/* Full asymmetry */
	return SD_ASYM_CPUCAPACITY | SD_ASYM_CPUCAPACITY_FULL;

}

__unsafe static void free_asym_cap_entry(struct rcu_head *head)
{
	struct asym_cap_data *entry = container_of(head, struct asym_cap_data, rcu);
	kfree(entry);
}

__unsafe static inline void asym_cpu_capacity_update_data(int cpu)
{
	unsigned long capacity = arch_scale_cpu_capacity(cpu);
	struct asym_cap_data *insert_entry = NULL;
	struct asym_cap_data *entry;

	/*
	 * Search if capacity already exits. If not, track which the entry
	 * where we should insert to keep the list ordered descending.
	 */
	list_for_each_entry(entry, &asym_cap_list, link) {
		if (capacity == entry->capacity)
			goto done;
		else if (!insert_entry && capacity > entry->capacity)
			insert_entry = list_prev_entry(entry, link);
	}

	entry = kzalloc(sizeof(*entry) + cpumask_size(), GFP_KERNEL);
	if (WARN_ONCE(!entry, "Failed to allocate memory for asymmetry data\n"))
		return;
	entry->capacity = capacity;

	/* If NULL then the new capacity is the smallest, add last. */
	if (!insert_entry)
		list_add_tail_rcu(&entry->link, &asym_cap_list);
	else
		list_add_rcu(&entry->link, &insert_entry->link);
done:
	__cpumask_set_cpu(cpu, cpu_capacity_span(entry));
}

/*
 * Build-up/update list of CPUs grouped by their capacities
 * An update requires explicit request to rebuild sched domains
 * with state indicating CPU topology changes.
 */
__unsafe static void asym_cpu_capacity_scan(void)
{
	struct asym_cap_data *entry, *next;
	int cpu;

	list_for_each_entry(entry, &asym_cap_list, link)
		cpumask_clear(cpu_capacity_span(entry));

	for_each_cpu_and(cpu, cpu_possible_mask, housekeeping_cpumask(HK_TYPE_DOMAIN))
		asym_cpu_capacity_update_data(cpu);

	list_for_each_entry_safe(entry, next, &asym_cap_list, link) {
		if (cpumask_empty(cpu_capacity_span(entry))) {
			list_del_rcu(&entry->link);
			call_rcu(&entry->rcu, free_asym_cap_entry);
		}
	}

	/*
	 * Only one capacity value has been detected i.e. this system is symmetric.
	 * No need to keep this data around.
	 */
	if (list_is_singular(&asym_cap_list)) {
		entry = list_first_entry(&asym_cap_list, typeof(*entry), link);
		list_del_rcu(&entry->link);
		call_rcu(&entry->rcu, free_asym_cap_entry);
	}
}

/*
 * Initializers for schedule domains
 * Non-inlined to reduce accumulated stack pressure in build_sched_domains()
 */

static _Atomic int default_relax_domain_level __ro_after_init = -1;
int sched_domain_level_max _Guarded_by(safec_sched_domains_lock);

static int __init setup_relax_domain_level(char *__safec_nullable str)
{
#ifdef __SAFE_C__
	const char *__null_terminated s;
	int val;

	if (!str)
		return 0;

	s = safec_boot_str(str);

	if (kstrtoint(s, 0, &val))
		pr_warn("Unable to set relax_domain_level\n");
	else
		default_relax_domain_level = val;
#else
	int val;

	if (!str)
		return 0;

	if (kstrtoint(str, 0, &val))
		pr_warn("Unable to set relax_domain_level\n");
	else
		default_relax_domain_level = val;
#endif

	return 1;
}
__setup("relax_domain_level=", setup_relax_domain_level);

static void set_domain_attribute(struct sched_domain *sd,
				 struct sched_domain_attr *__safec_nullable attr)
{
	int request;

	if (!attr || attr->relax_domain_level < 0) {
		if (default_relax_domain_level < 0)
			return;
		request = default_relax_domain_level;
	} else
		request = attr->relax_domain_level;

	if (sd->level >= request) {
		/* Turn off idle balance on this domain: */
		sd->flags &= ~(SD_BALANCE_WAKE|SD_BALANCE_NEWIDLE);
	}
}

static void __sdt_free(const struct cpumask *cpu_map);
static int __sdt_alloc(const struct cpumask *cpu_map);

static void __sds_free(struct s_data *d, const struct cpumask *cpu_map);
static int __sds_alloc(struct s_data *d, const struct cpumask *cpu_map);

static void __free_domain_allocs(struct s_data *d, enum s_alloc what,
				 const struct cpumask *cpu_map)
{
	switch (what) {
	case sa_rootdomain:
		__s_data_free_rd(d);
		fallthrough;
	case sa_sd:
		if (__s_data_has_sd(d))
			__s_data_free_sd(d);
		fallthrough;
	case sa_sd_shared:
		__sds_free(d, cpu_map);
		fallthrough;
	case sa_sd_storage:
		__sdt_free(cpu_map);
		fallthrough;
	case sa_none:
		break;
	}
}

static enum s_alloc
__visit_domain_allocation_hell(struct s_data *d, const struct cpumask *cpu_map)
{
	__s_data_zero(d);

	if (__sdt_alloc(cpu_map))
		return sa_sd_storage;
	if (__sds_alloc(d, cpu_map))
		return sa_sd_shared;
	if (!__s_data_alloc_sd(d))
		return sa_sd_shared;
	if (!__s_data_alloc_rd(d))
		return sa_sd;

	return sa_rootdomain;
}

/*
 * NULL the sd_data elements we've used to build the sched_domain and
 * sched_group structure so that the subsequent __free_domain_allocs()
 * will not free the data we're using.
 */
static void claim_allocations(int cpu, struct s_data *d)
{
	struct sched_domain *__safec_nullable sd;
	struct sched_domain_shared *__safec_nullable sds;

	sds = __s_data_sds_get(d, cpu);
	if (sds && atomic_read(&sds->ref))
		__s_data_sds_set(d, cpu, NULL);

	for (sd = __s_data_sd_get(d, cpu); sd; sd = safec_sd_parent(sd)) {
		sched_sdd_ptr_t sdd = sched_sd_get_sdd(sd);
		struct sched_group *__safec_nullable sg;
		struct sched_group_capacity *__safec_nullable sgc;

		WARN_ON_ONCE(safec_sdd_sd(sdd, cpu) != sd);
		safec_sdd_set_sd(sdd, cpu, NULL);

		sg = safec_sdd_sg(sdd, cpu);
		if (sg && atomic_read(&sg->ref))
			safec_sdd_set_sg(sdd, cpu, NULL);

		sgc = safec_sdd_sgc(sdd, cpu);
		if (sgc && atomic_read(&sgc->ref))
			safec_sdd_set_sgc(sdd, cpu, NULL);
	}
}

#ifdef CONFIG_NUMA
enum numa_topology_type sched_numa_topology_type;

/*
 * sched_domains_numa_distance is derived from sched_numa_node_distance
 * and provides a simplified view of NUMA distances used specifically
 * for building NUMA scheduling domains.
 */
static int			sched_domains_numa_levels;
static int			sched_numa_node_levels;

int				sched_max_numa_distance;
static int			*sched_domains_numa_distance;
static int			*sched_numa_node_distance;
static struct cpumask		***sched_domains_numa_masks;
#endif /* CONFIG_NUMA */

/*
 * SD_flags allowed in topology descriptions.
 *
 * These flags are purely descriptive of the topology and do not prescribe
 * behaviour. Behaviour is artificial and mapped in the below sd_init()
 * function. For details, see include/linux/sched/sd_flags.h.
 *
 *   SD_SHARE_CPUCAPACITY
 *   SD_SHARE_LLC
 *   SD_CLUSTER
 *   SD_NUMA
 *
 * Odd one out, which beside describing the topology has a quirk also
 * prescribes the desired behaviour that goes along with it:
 *
 *   SD_ASYM_PACKING        - describes SMT quirks
 */
#define TOPOLOGY_SD_FLAGS		\
	(SD_SHARE_CPUCAPACITY	|	\
	 SD_CLUSTER		|	\
	 SD_SHARE_LLC		|	\
	 SD_NUMA		|	\
	 SD_ASYM_PACKING)

__unsafe static inline struct sched_domain *__safec_nullable
safec_sd_init_fields(const struct sched_domain_topology_level *tl, int cpu,
		     const struct sched_domain *__safec_nullable child,
		     int sd_weight, int sd_flags, u64 now)
{
	struct sched_domain *__safec_nullable sd =
		safec_sdd_sd(safec_tl_sdd((struct sched_domain_topology_level *)tl), cpu);

	if (!sd)
		return NULL;
	*sd = (struct sched_domain){
		.min_interval		= sd_weight,
		.max_interval		= 2*sd_weight,
		.busy_factor		= 16,
		.imbalance_pct		= 117,

		.cache_nice_tries	= 0,

		.flags			= 1*SD_BALANCE_NEWIDLE
					| 1*SD_BALANCE_EXEC
					| 1*SD_BALANCE_FORK
					| 0*SD_BALANCE_WAKE
					| 1*SD_WAKE_AFFINE
					| 0*SD_SHARE_CPUCAPACITY
					| 0*SD_SHARE_LLC
					| 0*SD_SERIALIZE
					| 1*SD_PREFER_SIBLING
					| 0*SD_NUMA
					| sd_flags
					,

		.last_balance		= jiffies,
		.balance_interval	= sd_weight,

		/* 50% success rate */
		.newidle_call		= 512,
		.newidle_success	= 256,
		.newidle_ratio		= 512,
		.newidle_stamp		= now,

		.max_newidle_lb_cost	= 0,
		.last_decay_max_lb_cost	= jiffies,
		.child			= (struct sched_domain *)child,
		.name			= tl->name,
	};
	return sd;
}

__unsafe static __always_inline struct cpumask *__safec_nullable
__ksc_sd_and_tl_mask(struct sched_domain_topology_level *tl,
		       const struct cpumask *cpu_map, int cpu)
{
	struct sched_domain *__safec_nullable sd =
		safec_sdd_sd(safec_tl_sdd(tl), cpu);
	const struct cpumask *tl_mask;
	struct cpumask *sd_span;

	if (!sd)
		return NULL;
	tl_mask = safec_tl_call_mask(tl, cpu);
	sd_span = safec_sd_span(sd);
	cpumask_and(sd_span, cpu_map, tl_mask);
	return sd_span;
}

__unsafe static __always_inline struct sched_domain *__safec_nullable
safec_sd_bind_sdd(struct sched_domain_topology_level *tl, int cpu)
{
	struct sd_data *sdd = safec_tl_sdd(tl);
	struct sched_domain *__safec_nullable sd = safec_sdd_sd(sdd, cpu);

	if (sd)
		sched_sd_set_sdd(sd, sdd);
	return sd;
}

static struct sched_domain *__safec_nullable
sd_init(struct sched_domain_topology_level *tl,
	const struct cpumask *cpu_map,
	struct sched_domain *__safec_nullable child, int cpu)
{
	struct sd_data *sdd = safec_tl_sdd(tl);
	struct sched_domain *__safec_nullable sd = safec_sdd_sd(sdd, cpu);
	int sd_id, sd_weight, sd_flags;
	struct cpumask *sd_span;
	u64 now = sched_clock();

	if (!sd || !safec_tl_has_mask(tl))
		return 0;

	sd_span = __ksc_sd_and_tl_mask(tl, cpu_map, cpu);
	if (!sd_span)
		return 0;
	sd_weight = cpumask_weight(sd_span);
	sd_id = cpumask_first(sd_span);

	sd_flags = safec_tl_call_flags(tl);
	if (WARN_ONCE(sd_flags & ~TOPOLOGY_SD_FLAGS,
		      "wrong sd_flags in topology description\n"))
		sd_flags &= TOPOLOGY_SD_FLAGS;
#ifdef CONFIG_SCHED_SMT
	if (sched_smt_asym_packing && (sd_flags & SD_SHARE_CPUCAPACITY))
		sd_flags |= SD_ASYM_PACKING;
#endif
	sd_flags |= asym_cpu_capacity_classify(sd_span, cpu_map);

	sd = safec_sd_init_fields(tl, cpu, child, sd_weight, sd_flags, now);
	if (!sd)
		return 0;

	WARN_ONCE((sd->flags & (SD_SHARE_CPUCAPACITY | SD_ASYM_CPUCAPACITY)) ==
		  (SD_SHARE_CPUCAPACITY | SD_ASYM_CPUCAPACITY),
		  "CPU capacity asymmetry not supported on SMT\n");

	/*
	 * Convert topological properties into behaviour.
	 */
	if (sd->flags & SD_SHARE_CPUCAPACITY) {
		sd->imbalance_pct = 110;

	} else if (sd->flags & SD_SHARE_LLC) {
		sd->imbalance_pct = 117;
		sd->cache_nice_tries = 1;

#ifdef CONFIG_NUMA
	} else if (sd->flags & SD_NUMA) {
		sd->cache_nice_tries = 2;

		sd->flags &= ~SD_PREFER_SIBLING;
		sd->flags |= SD_SERIALIZE;
		if (sched_domains_numa_distance[tl->numa_level] > node_reclaim_distance) {
			sd->flags &= ~(SD_BALANCE_EXEC |
				       SD_BALANCE_FORK |
				       SD_WAKE_AFFINE);
		}

#endif /* CONFIG_NUMA */
	} else {
		sd->cache_nice_tries = 1;
	}

	return safec_sd_bind_sdd(tl, cpu);
}

#ifdef CONFIG_SCHED_SMT
int cpu_smt_flags(void)
{
	return SD_SHARE_CPUCAPACITY | SD_SHARE_LLC;
}

const struct cpumask *tl_smt_mask(struct sched_domain_topology_level *tl, int cpu)
{
	return cpu_smt_mask(cpu);
}
#endif

#ifdef CONFIG_SCHED_CLUSTER
int cpu_cluster_flags(void)
{
	return SD_CLUSTER | SD_SHARE_LLC;
}

__unsafe const struct cpumask *tl_cls_mask(struct sched_domain_topology_level *tl, int cpu)
{
	return cpu_clustergroup_mask(cpu);
}
#endif

#ifdef CONFIG_SCHED_MC
int cpu_core_flags(void)
{
	return SD_SHARE_LLC;
}

__unsafe const struct cpumask *tl_mc_mask(struct sched_domain_topology_level *tl, int cpu)
{
	return cpu_coregroup_mask(cpu);
}

/*
 * Majority of architectures have LLC at MC domain level with exception
 * such as powerpc. Provide a way for arch to specify where its LLC is
 * if it falls in exception category
 */
# ifndef arch_llc_mask
#define arch_llc_mask(cpu) cpu_coregroup_mask(cpu)
# endif

#else
#define arch_llc_mask(cpu) cpumask_of(cpu)
#endif

#define llc_mask(cpu) arch_llc_mask(cpu)

__unsafe static inline const struct cpumask *_Static
safec_llc_mask(int cpu)
{
	return llc_mask(cpu);
}

__unsafe static inline const struct cpumask *
safec_tl_cpu_node_mask(struct sched_domain_topology_level *tl, int cpu)
{
	return cpu_node_mask(cpu);
}

const struct cpumask *tl_pkg_mask(struct sched_domain_topology_level *tl, int cpu)
{
	return safec_tl_cpu_node_mask(tl, cpu);
}

/*
 * Topology list, bottom-up.
 */
#ifdef __SAFE_C__
#define __SDTL_ELEM(maskfn, flagsfn, dname) \
	{ .mask = maskfn, .sd_flags = flagsfn, .name = #dname }
__unsafe static struct sched_domain_topology_level default_topology[] = {
#ifdef CONFIG_SCHED_SMT
	__SDTL_ELEM(tl_smt_mask, cpu_smt_flags, SMT),
#endif

#ifdef CONFIG_SCHED_CLUSTER
	__SDTL_ELEM(tl_cls_mask, cpu_cluster_flags, CLS),
#endif

#ifdef CONFIG_SCHED_MC
	__SDTL_ELEM(tl_mc_mask, cpu_core_flags, MC),
#endif
	__SDTL_ELEM(tl_pkg_mask, NULL, PKG),
	{ NULL, },
};

struct safec_sdtl_box {
	struct sched_domain_topology_level *_Unchecked __safec_nullable ptr;
};
__unsafe static struct safec_sdtl_box __safec_sdtl_box = {
	.ptr = default_topology,
};
__unsafe static struct safec_sdtl_box __safec_sdtl_saved_box;

__unsafe static __always_inline struct sched_domain_topology_level *__safec_nullable
__ksc_sdtl_get(const struct safec_sdtl_box *box)
{
	return __unsafe_forge_single(struct sched_domain_topology_level *__safec_nullable,
				     box->ptr);
}

__unsafe static __always_inline void
__ksc_sdtl_set(struct safec_sdtl_box *box,
		 struct sched_domain_topology_level *__safec_nullable p)
{
	box->ptr = __unsafe_forge_single(
		struct sched_domain_topology_level *_Unchecked __safec_nullable, p);
}
#define __safec_topology_get()		__ksc_sdtl_get(&__safec_sdtl_box)
#define __safec_topology_set(v)		__ksc_sdtl_set(&__safec_sdtl_box, (v))
#define __safec_topology_saved_get()	__ksc_sdtl_get(&__safec_sdtl_saved_box)
#define __safec_topology_saved_set(v)	__ksc_sdtl_set(&__safec_sdtl_saved_box, (v))

#define __safec_topology_head()		__ksc_sdtl_get(&__safec_sdtl_box)
#else
static struct sched_domain_topology_level default_topology[] = {
#ifdef CONFIG_SCHED_SMT
	SDTL_INIT(tl_smt_mask, cpu_smt_flags, SMT),
#endif

#ifdef CONFIG_SCHED_CLUSTER
	SDTL_INIT(tl_cls_mask, cpu_cluster_flags, CLS),
#endif

#ifdef CONFIG_SCHED_MC
	SDTL_INIT(tl_mc_mask, cpu_core_flags, MC),
#endif
	SDTL_INIT(tl_pkg_mask, NULL, PKG),
	{ NULL, },
};

static struct sched_domain_topology_level *sched_domain_topology =
	default_topology;
static struct sched_domain_topology_level *__safec_nullable sched_domain_topology_saved;
#define __safec_topology_get()		sched_domain_topology
#define __safec_topology_head()		sched_domain_topology
#define __safec_topology_set(v)		(sched_domain_topology = (v))
#define __safec_topology_saved_get()	sched_domain_topology_saved
#define __safec_topology_saved_set(v)	(sched_domain_topology_saved = (v))
#endif

__unsafe static inline struct sched_domain_topology_level *
sd_topology_next(struct sched_domain_topology_level *tl)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct sched_domain_topology_level *,
				     (void *)((unsigned long)tl + sizeof(*tl)));
#else
	return tl + 1;
#endif
}

#ifdef __SAFE_C__
#define for_each_sd_topology(tl)			\
	for (tl = __safec_topology_head(); tl && safec_tl_has_mask(tl); tl = sd_topology_next(tl))
#else
#define for_each_sd_topology(tl)			\
	for (tl = sched_domain_topology; tl->mask; tl = sd_topology_next(tl))
#endif

void __init set_sched_topology(struct sched_domain_topology_level *tl)
{
	if (WARN_ON_ONCE(sched_smp_initialized))
		return;

	__unsafe {
		__safec_topology_set(tl);
		__safec_topology_saved_set(0);
	}
}

#ifdef CONFIG_NUMA
static int cpu_numa_flags(void)
{
	return SD_NUMA;
}

static const struct cpumask *sd_numa_mask(struct sched_domain_topology_level *tl, int cpu)
{
	return sched_domains_numa_masks[tl->numa_level][cpu_to_node(cpu)];
}

static void sched_numa_warn(const char *str)
{
	static int done = false;
	int i,j;

	if (done)
		return;

	done = true;

	printk(KERN_WARNING "ERROR: %s\n\n", str);

	for (i = 0; i < nr_node_ids; i++) {
		printk(KERN_WARNING "  ");
		for (j = 0; j < nr_node_ids; j++) {
			if (!node_state(i, N_CPU) || !node_state(j, N_CPU))
				printk(KERN_CONT "(%02d) ", node_distance(i,j));
			else
				printk(KERN_CONT " %02d  ", node_distance(i,j));
		}
		printk(KERN_CONT "\n");
	}
	printk(KERN_WARNING "\n");
}

bool find_numa_distance(int distance)
{
	bool found = false;
	int i, *distances;

	if (distance == node_distance(0, 0))
		return true;

	rcu_read_lock();
	distances = rcu_dereference(sched_numa_node_distance);
	if (!distances)
		goto unlock;
	for (i = 0; i < sched_numa_node_levels; i++) {
		if (distances[i] == distance) {
			found = true;
			break;
		}
	}
unlock:
	rcu_read_unlock();

	return found;
}

#define for_each_cpu_node_but(n, nbut)		\
	for_each_node_state(n, N_CPU)		\
		if (n == nbut)			\
			continue;		\
		else

/*
 * A system can have three types of NUMA topology:
 * NUMA_DIRECT: all nodes are directly connected, or not a NUMA system
 * NUMA_GLUELESS_MESH: some nodes reachable through intermediary nodes
 * NUMA_BACKPLANE: nodes can reach other nodes through a backplane
 *
 * The difference between a glueless mesh topology and a backplane
 * topology lies in whether communication between not directly
 * connected nodes goes through intermediary nodes (where programs
 * could run), or through backplane controllers. This affects
 * placement of programs.
 *
 * The type of topology can be discerned with the following tests:
 * - If the maximum distance between any nodes is 1 hop, the system
 *   is directly connected.
 * - If for two nodes A and B, located N > 1 hops away from each other,
 *   there is an intermediary node C, which is < N hops away from both
 *   nodes A and B, the system is a glueless mesh.
 */
static void init_numa_topology_type(int offline_node)
{
	int a, b, c, n;

	n = sched_max_numa_distance;

	if (sched_domains_numa_levels <= 2) {
		sched_numa_topology_type = NUMA_DIRECT;
		return;
	}

	for_each_cpu_node_but(a, offline_node) {
		for_each_cpu_node_but(b, offline_node) {
			/* Find two nodes furthest removed from each other. */
			if (node_distance(a, b) < n)
				continue;

			/* Is there an intermediary node between a and b? */
			for_each_cpu_node_but(c, offline_node) {
				if (node_distance(a, c) < n &&
				    node_distance(b, c) < n) {
					sched_numa_topology_type =
							NUMA_GLUELESS_MESH;
					return;
				}
			}

			sched_numa_topology_type = NUMA_BACKPLANE;
			return;
		}
	}

	pr_err("Failed to find a NUMA topology type, defaulting to DIRECT\n");
	sched_numa_topology_type = NUMA_DIRECT;
}


#define NR_DISTANCE_VALUES (1 << DISTANCE_BITS)

/*
 * An architecture could modify its NUMA distance, to change
 * grouping of NUMA nodes and number of NUMA levels when creating
 * NUMA level sched domains.
 *
 * A NUMA level is created for each unique
 * arch_sched_node_distance.
 */
static int numa_node_dist(int i, int j)
{
	return node_distance(i, j);
}

int arch_sched_node_distance(int from, int to)
			     __weak __alias(numa_node_dist);

static bool modified_sched_node_distance(void)
{
	return numa_node_dist != arch_sched_node_distance;
}

static int sched_record_numa_dist(int offline_node, int (*n_dist)(int, int),
				  int **dist, int *levels)
{
	unsigned long *distance_map __free(bitmap) = NULL;
	int nr_levels = 0;
	int i, j;
	int *distances;

	/*
	 * O(nr_nodes^2) de-duplicating selection sort -- in order to find the
	 * unique distances in the node_distance() table.
	 */
	distance_map = bitmap_alloc(NR_DISTANCE_VALUES, GFP_KERNEL);
	if (!distance_map)
		return -ENOMEM;

	bitmap_zero(distance_map, NR_DISTANCE_VALUES);
	for_each_cpu_node_but(i, offline_node) {
		for_each_cpu_node_but(j, offline_node) {
			int distance = n_dist(i, j);

			if (distance < LOCAL_DISTANCE || distance >= NR_DISTANCE_VALUES) {
				sched_numa_warn("Invalid distance value range");
				return -EINVAL;
			}

			bitmap_set(distance_map, distance, 1);
		}
	}
	/*
	 * We can now figure out how many unique distance values there are and
	 * allocate memory accordingly.
	 */
	nr_levels = bitmap_weight(distance_map, NR_DISTANCE_VALUES);

	distances = kzalloc_objs(int, nr_levels);
	if (!distances)
		return -ENOMEM;

	for (i = 0, j = 0; i < nr_levels; i++, j++) {
		j = find_next_bit(distance_map, NR_DISTANCE_VALUES, j);
		distances[i] = j;
	}
	*dist = distances;
	*levels = nr_levels;

	return 0;
}

void sched_init_numa(int offline_node)
{
	struct sched_domain_topology_level *tl;
	int nr_levels, nr_node_levels;
	int i, j;
	int *distances, *domain_distances;
	struct cpumask ***masks;

	/* Record the NUMA distances from SLIT table */
	if (sched_record_numa_dist(offline_node, numa_node_dist, &distances,
				   &nr_node_levels))
		return;

	/* Record modified NUMA distances for building sched domains */
	if (modified_sched_node_distance()) {
		if (sched_record_numa_dist(offline_node, arch_sched_node_distance,
					   &domain_distances, &nr_levels)) {
			kfree(distances);
			return;
		}
	} else {
		domain_distances = distances;
		nr_levels = nr_node_levels;
	}
	rcu_assign_pointer(sched_numa_node_distance, distances);
	WRITE_ONCE(sched_max_numa_distance, distances[nr_node_levels - 1]);
	WRITE_ONCE(sched_numa_node_levels, nr_node_levels);

	/*
	 * 'nr_levels' contains the number of unique distances
	 *
	 * The sched_domains_numa_distance[] array includes the actual distance
	 * numbers.
	 */

	/*
	 * Here, we should temporarily reset sched_domains_numa_levels to 0.
	 * If it fails to allocate memory for array sched_domains_numa_masks[][],
	 * the array will contain less then 'nr_levels' members. This could be
	 * dangerous when we use it to iterate array sched_domains_numa_masks[][]
	 * in other functions.
	 *
	 * We reset it to 'nr_levels' at the end of this function.
	 */
	rcu_assign_pointer(sched_domains_numa_distance, domain_distances);

	sched_domains_numa_levels = 0;

	masks = kzalloc(sizeof(void *) * nr_levels, GFP_KERNEL);
	if (!masks)
		return;

	/*
	 * Now for each level, construct a mask per node which contains all
	 * CPUs of nodes that are that many hops away from us.
	 */
	for (i = 0; i < nr_levels; i++) {
		masks[i] = kzalloc(nr_node_ids * sizeof(void *), GFP_KERNEL);
		if (!masks[i])
			return;

		for_each_cpu_node_but(j, offline_node) {
			struct cpumask *mask = kzalloc(cpumask_size(), GFP_KERNEL);
			int k;

			if (!mask)
				return;

			masks[i][j] = mask;

			for_each_cpu_node_but(k, offline_node) {
				if (sched_debug() &&
				    (arch_sched_node_distance(j, k) !=
				     arch_sched_node_distance(k, j)))
					sched_numa_warn("Node-distance not symmetric");

				if (arch_sched_node_distance(j, k) >
				    sched_domains_numa_distance[i])
					continue;

				cpumask_or(mask, mask, cpumask_of_node(k));
			}
		}
	}
	rcu_assign_pointer(sched_domains_numa_masks, masks);

	/* Compute default topology size */
	{
		struct sched_domain_topology_level *cur;

		__unsafe {
			cur = __safec_topology_get();
		}
		for (i = 0; cur[i].mask; i++);

		tl = kzalloc((i + nr_levels + 1) *
				sizeof(struct sched_domain_topology_level), GFP_KERNEL);
		if (!tl)
			return;

		/*
		 * Copy the default topology bits..
		 */
		for (i = 0; cur[i].mask; i++)
			tl[i] = cur[i];
	}

	/*
	 * Add the NUMA identity distance, aka single NODE.
	 */
	tl[i++] = SDTL_INIT(sd_numa_mask, NULL, NODE);

	/*
	 * .. and append 'j' levels of NUMA goodness.
	 */
	for (j = 1; j < nr_levels; i++, j++) {
		tl[i] = SDTL_INIT(sd_numa_mask, cpu_numa_flags, NUMA);
		tl[i].numa_level = j;
	}

	__unsafe {
		__safec_topology_saved_set(__safec_topology_get());
		__safec_topology_set(tl);
	}

	sched_domains_numa_levels = nr_levels;

	init_numa_topology_type(offline_node);
}


static void sched_reset_numa(void)
{
	int nr_levels, *distances, *dom_distances = NULL;
	struct cpumask ***masks;

	nr_levels = sched_domains_numa_levels;
	sched_numa_node_levels = 0;
	sched_domains_numa_levels = 0;
	sched_max_numa_distance = 0;
	sched_numa_topology_type = NUMA_DIRECT;
	distances = sched_numa_node_distance;
	if (sched_numa_node_distance != sched_domains_numa_distance)
		dom_distances = sched_domains_numa_distance;
	rcu_assign_pointer(sched_numa_node_distance, NULL);
	rcu_assign_pointer(sched_domains_numa_distance, NULL);
	masks = sched_domains_numa_masks;
	rcu_assign_pointer(sched_domains_numa_masks, NULL);
	if (distances || masks) {
		int i, j;

		synchronize_rcu();
		kfree(distances);
		kfree(dom_distances);
		for (i = 0; i < nr_levels && masks; i++) {
			if (!masks[i])
				continue;
			for_each_node(j)
				kfree(masks[i][j]);
			kfree(masks[i]);
		}
		kfree(masks);
	}
	{
		struct sched_domain_topology_level *__safec_nullable saved;
		struct sched_domain_topology_level *__safec_nullable cur;

		__unsafe {
			saved = __safec_topology_saved_get();
			cur = __safec_topology_get();
		}
		if (saved) {
			kfree(cur);
			__unsafe {
				__safec_topology_set(saved);
				__safec_topology_saved_set(NULL);
			}
		}
	}
}

/*
 * Call with hotplug lock held
 */
void sched_update_numa(int cpu, bool online)
{
	int node;

	node = cpu_to_node(cpu);
	/*
	 * Scheduler NUMA topology is updated when the first CPU of a
	 * node is onlined or the last CPU of a node is offlined.
	 */
	if (cpumask_weight(cpumask_of_node(node)) != 1)
		return;

	sched_reset_numa();
	sched_init_numa(online ? NUMA_NO_NODE : node);
}

void sched_domains_numa_masks_set(unsigned int cpu)
{
	int node = cpu_to_node(cpu);
	int i, j;

	for (i = 0; i < sched_domains_numa_levels; i++) {
		for (j = 0; j < nr_node_ids; j++) {
			if (!node_state(j, N_CPU))
				continue;

			/* Set ourselves in the remote node's masks */
			if (arch_sched_node_distance(j, node) <=
			    sched_domains_numa_distance[i])
				cpumask_set_cpu(cpu, sched_domains_numa_masks[i][j]);
		}
	}
}

void sched_domains_numa_masks_clear(unsigned int cpu)
{
	int i, j;

	for (i = 0; i < sched_domains_numa_levels; i++) {
		for (j = 0; j < nr_node_ids; j++) {
			if (sched_domains_numa_masks[i][j])
				cpumask_clear_cpu(cpu, sched_domains_numa_masks[i][j]);
		}
	}
}

/*
 * sched_numa_find_closest() - given the NUMA topology, find the cpu
 *                             closest to @cpu from @cpumask.
 * cpumask: cpumask to find a cpu from
 * cpu: cpu to be close to
 *
 * returns: cpu, or nr_cpu_ids when nothing found.
 */
int sched_numa_find_closest(const struct cpumask *cpus, int cpu)
{
	int i, j = cpu_to_node(cpu), found = nr_cpu_ids;
	struct cpumask ***masks;

	rcu_read_lock();
	masks = rcu_dereference(sched_domains_numa_masks);
	if (!masks)
		goto unlock;
	for (i = 0; i < sched_domains_numa_levels; i++) {
		if (!masks[i][j])
			break;
		cpu = cpumask_any_and_distribute(cpus, masks[i][j]);
		if (cpu < nr_cpu_ids) {
			found = cpu;
			break;
		}
	}
unlock:
	rcu_read_unlock();

	return found;
}

struct __cmp_key {
	const struct cpumask *cpus;
	struct cpumask ***masks;
	int node;
	int cpu;
	int w;
};

static int hop_cmp(const void *a, const void *b)
{
	struct cpumask **prev_hop, **cur_hop = *(struct cpumask ***)b;
	struct __cmp_key *k = (struct __cmp_key *)a;

	if (cpumask_weight_and(k->cpus, cur_hop[k->node]) <= k->cpu)
		return 1;

	if (b == k->masks) {
		k->w = 0;
		return 0;
	}

	prev_hop = *((struct cpumask ***)b - 1);
	k->w = cpumask_weight_and(k->cpus, prev_hop[k->node]);
	if (k->w <= k->cpu)
		return 0;

	return -1;
}

/**
 * sched_numa_find_nth_cpu() - given the NUMA topology, find the Nth closest CPU
 *                             from @cpus to @cpu, taking into account distance
 *                             from a given @node.
 * @cpus: cpumask to find a cpu from
 * @cpu: CPU to start searching
 * @node: NUMA node to order CPUs by distance
 *
 * Return: cpu, or nr_cpu_ids when nothing found.
 */
int sched_numa_find_nth_cpu(const struct cpumask *cpus, int cpu, int node)
{
	struct __cmp_key k = { .cpus = cpus, .cpu = cpu };
	struct cpumask ***hop_masks;
	int hop, ret = nr_cpu_ids;

	if (node == NUMA_NO_NODE)
		return cpumask_nth_and(cpu, cpus, cpu_online_mask);

	rcu_read_lock();

	/* CPU-less node entries are uninitialized in sched_domains_numa_masks */
	node = numa_nearest_node(node, N_CPU);
	k.node = node;

	k.masks = rcu_dereference(sched_domains_numa_masks);
	if (!k.masks)
		goto unlock;

	hop_masks = bsearch(&k, k.masks, sched_domains_numa_levels, sizeof(k.masks[0]), hop_cmp);
	if (!hop_masks)
		goto unlock;
	hop = hop_masks	- k.masks;

	ret = hop ?
		cpumask_nth_and_andnot(cpu - k.w, cpus, k.masks[hop][node], k.masks[hop-1][node]) :
		cpumask_nth_and(cpu, cpus, k.masks[0][node]);
unlock:
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(sched_numa_find_nth_cpu);

/**
 * sched_numa_hop_mask() - Get the cpumask of CPUs at most @hops hops away from
 *                         @node
 * @node: The node to count hops from.
 * @hops: Include CPUs up to that many hops away. 0 means local node.
 *
 * Return: On success, a pointer to a cpumask of CPUs at most @hops away from
 * @node, an error value otherwise.
 *
 * Requires rcu_lock to be held. Returned cpumask is only valid within that
 * read-side section, copy it if required beyond that.
 *
 * Note that not all hops are equal in distance; see sched_init_numa() for how
 * distances and masks are handled.
 * Also note that this is a reflection of sched_domains_numa_masks, which may change
 * during the lifetime of the system (offline nodes are taken out of the masks).
 */
const struct cpumask *sched_numa_hop_mask(unsigned int node, unsigned int hops)
{
	struct cpumask ***masks;

	if (node >= nr_node_ids || hops >= sched_domains_numa_levels)
		return ERR_PTR(-EINVAL);

	masks = rcu_dereference(sched_domains_numa_masks);
	if (!masks)
		return ERR_PTR(-EBUSY);

	return masks[hops][node];
}
EXPORT_SYMBOL_GPL(sched_numa_hop_mask);

#endif /* CONFIG_NUMA */

__unsafe static inline int safec_sdd_alloc_percpu(struct sd_data *sdd)
{
	sdd->sd = alloc_percpu(struct sched_domain *);
	if (!sdd->sd)
		return -ENOMEM;

	sdd->sg = alloc_percpu(struct sched_group *);
	if (!sdd->sg)
		return -ENOMEM;

	sdd->sgc = alloc_percpu(struct sched_group_capacity *);
	if (!sdd->sgc)
		return -ENOMEM;

	return 0;
}

__unsafe static inline int safec_sdd_alloc_cpu(struct sd_data *sdd, int cpu)
{
	struct sched_domain *sd;
	struct sched_group *sg;
	struct sched_group_capacity *sgc;

	sd = kzalloc_node(sizeof(struct sched_domain) + cpumask_size(),
			  GFP_KERNEL, cpu_to_node(cpu));
	if (!sd)
		return -ENOMEM;
	*per_cpu_ptr(sdd->sd, cpu) = sd;

	sg = kzalloc_node(sizeof(struct sched_group) + cpumask_size(),
			  GFP_KERNEL, cpu_to_node(cpu));
	if (!sg)
		return -ENOMEM;
	sg->next = sg;
	*per_cpu_ptr(sdd->sg, cpu) = sg;

	sgc = kzalloc_node(sizeof(struct sched_group_capacity) + cpumask_size(),
			   GFP_KERNEL, cpu_to_node(cpu));
	if (!sgc)
		return -ENOMEM;
	sgc->id = cpu;
	*per_cpu_ptr(sdd->sgc, cpu) = sgc;
	return 0;
}

__unsafe static inline void safec_sdd_free_cpu(struct sd_data *sdd, int cpu)
{
	if (sdd->sd) {
		struct sched_domain *sd = *per_cpu_ptr(sdd->sd, cpu);

		if (sd && (sd->flags & SD_NUMA))
			free_sched_groups(sd->groups, 0);
		kfree(*per_cpu_ptr(sdd->sd, cpu));
	}
	if (sdd->sg)
		kfree(*per_cpu_ptr(sdd->sg, cpu));
	if (sdd->sgc)
		kfree(*per_cpu_ptr(sdd->sgc, cpu));
}

__unsafe static inline void safec_sdd_free_percpu(struct sd_data *sdd)
{
	sched_free_percpu(sdd->sd);
	sdd->sd = NULL;
	sched_free_percpu(sdd->sg);
	sdd->sg = NULL;
	sched_free_percpu(sdd->sgc);
	sdd->sgc = NULL;
}

static int __sdt_alloc(const struct cpumask *cpu_map)
{
	struct sched_domain_topology_level *tl;
	int j;

	for_each_sd_topology(tl) {
		struct sd_data *sdd = safec_tl_sdd(tl);
		int err;

		err = safec_sdd_alloc_percpu(sdd);
		if (err)
			return err;

		for_each_cpu(j, cpu_map) {
			err = safec_sdd_alloc_cpu(sdd, j);
			if (err)
				return err;
		}
	}

	return 0;
}

static void __sdt_free(const struct cpumask *cpu_map)
{
	struct sched_domain_topology_level *tl;
	int j;

	for_each_sd_topology(tl) {
		struct sd_data *sdd = safec_tl_sdd(tl);

		for_each_cpu(j, cpu_map)
			safec_sdd_free_cpu(sdd, j);
		safec_sdd_free_percpu(sdd);
	}
}

__unsafe static inline int safec_s_data_alloc_sds_cpu(struct s_data *d, int cpu)
{
	struct sched_domain_shared *sds;

	sds = kzalloc_node(sizeof(struct sched_domain_shared),
			   GFP_KERNEL, cpu_to_node(cpu));
	if (!sds)
		return -ENOMEM;

	__s_data_sds_set(d, cpu, sds);
	return 0;
}

static int __sds_alloc(struct s_data *d, const struct cpumask *cpu_map)
{
	int j;

	if (!__s_data_alloc_sds(d))
		return -ENOMEM;

	for_each_cpu(j, cpu_map) {
		int err = safec_s_data_alloc_sds_cpu(d, j);

		if (err)
			return err;
	}

	return 0;
}

static void __sds_free(struct s_data *d, const struct cpumask *cpu_map)
{
	int j;

	if (!__s_data_has_sds(d))
		return;

	for_each_cpu(j, cpu_map)
		kfree(__s_data_sds_get(d, j));

	__s_data_free_sds(d);
}

static struct sched_domain *__safec_nullable
build_sched_domain(struct sched_domain_topology_level *tl,
		const struct cpumask *cpu_map,
		struct sched_domain_attr *__safec_nullable attr,
		struct sched_domain *__safec_nullable child, int cpu)
	_Requires(&safec_sched_domains_lock)
{
	struct sched_domain *__safec_nullable sd = sd_init(tl, cpu_map, child, cpu);

	if (!sd)
		return 0;

	if (child) {
		sd->level = child->level + 1;
		sched_domain_level_max = max(sched_domain_level_max, sd->level);
		safec_sd_set_parent(child, sd);

		if (!cpumask_subset(safec_sd_span(child),
				    safec_sd_span(sd))) {
			pr_err("BUG: arch topology borken\n");
			pr_err("     the %s domain not a subset of the %s domain\n",
					safec_sd_name(child), safec_sd_name(sd));
			/* Fixup, ensure @sd has at least @child CPUs. */
			cpumask_or(safec_sd_span(sd),
				   safec_sd_span_const(sd),
				   safec_sd_span_const(child));
		}

	}
	set_domain_attribute(sd, attr);

	return sd;
}

/*
 * Ensure topology masks are sane, i.e. there are no conflicts (overlaps) for
 * any two given CPUs on non-NUMA topology levels.
 */
static bool topology_span_sane(const struct cpumask *cpu_map)
	_Requires(&safec_sched_domains_lock)
{
	struct sched_domain_topology_level *tl;
	int cpu;

	lockdep_assert_held(&sched_domains_mutex);

	for_each_sd_topology(tl) {
		int tl_common_flags = safec_tl_call_flags(tl);

		/* NUMA levels are allowed to overlap */
		if ((tl_common_flags & SD_NUMA) || !safec_tl_has_mask(tl))
			continue;

		cpumask_clear(sched_domains_tmpmask);
		cpumask_clear(sched_domains_tmpmask2);

		/*
		 * Non-NUMA levels cannot partially overlap - they must be either
		 * completely equal or completely disjoint. Otherwise we can end up
		 * breaking the sched_group lists - i.e. a later get_group() pass
		 * breaks the linking done for an earlier span.
		 */
		for_each_cpu(cpu, cpu_map) {
			const struct cpumask *tl_cpu_mask = safec_tl_call_mask(tl, cpu);
			int id;

			/* lowest bit set in this mask is used as a unique id */
			id = cpumask_first(tl_cpu_mask);

			if (cpumask_test_cpu(id, sched_domains_tmpmask2)) {
				/* First CPU has already been seen, ensure identical spans */
				if (!cpumask_equal(safec_tl_call_mask(tl, id), tl_cpu_mask))
					return false;
			} else {
				/* First CPU hasn't been seen before, ensure it's a completely new span */
				if (cpumask_intersects(tl_cpu_mask, sched_domains_tmpmask))
					return false;

				cpumask_or(sched_domains_tmpmask, sched_domains_tmpmask, tl_cpu_mask);
				cpumask_set_cpu(id, sched_domains_tmpmask2);
			}
		}
	}
	return true;
}

/*
 * Calculate an allowed NUMA imbalance such that LLCs do not get
 * imbalanced.
 */
static void adjust_numa_imbalance(struct sched_domain *sd_llc)
{
	struct sched_domain *__safec_nullable llc_parent = safec_sd_parent(sd_llc);
	struct sched_domain *__safec_nullable parent;
	unsigned int imb_span = 1;
	unsigned int imb = 0;
	unsigned int nr_llcs;

	WARN_ON(!(sd_llc->flags & SD_SHARE_LLC));
	if (!llc_parent) {
		WARN_ON(1);
		return;
	}

	/*
	 * For a single LLC per node, allow an
	 * imbalance up to 12.5% of the node. This is
	 * arbitrary cutoff based two factors -- SMT and
	 * memory channels. For SMT-2, the intent is to
	 * avoid premature sharing of HT resources but
	 * SMT-4 or SMT-8 *may* benefit from a different
	 * cutoff. For memory channels, this is a very
	 * rough estimate of how many channels may be
	 * active and is based on recent CPUs with
	 * many cores.
	 *
	 * For multiple LLCs, allow an imbalance
	 * until multiple tasks would share an LLC
	 * on one node while LLCs on another node
	 * remain idle. This assumes that there are
	 * enough logical CPUs per LLC to avoid SMT
	 * factors and that there is a correlation
	 * between LLCs and memory channels.
	 */
	nr_llcs = llc_parent->span_weight / sd_llc->span_weight;
	if (nr_llcs == 1)
		imb = llc_parent->span_weight >> 3;
	else
		imb = nr_llcs;

	imb = max(1U, imb);
	llc_parent->imb_numa_nr = imb;

	/*
	 * Set span based on the first NUMA domain.
	 *
	 * NUMA systems always add a NODE domain before
	 * iterating the NUMA domains. Since this is before
	 * degeneration, start from sd_llc's parent's
	 * parent which is the lowest an SD_NUMA domain can
	 * be relative to sd_llc.
	 */
	parent = safec_sd_parent(llc_parent);
	while (parent && !(parent->flags & SD_NUMA))
		parent = safec_sd_parent(parent);

	imb_span = parent ? parent->span_weight : llc_parent->span_weight;

	/* Update the upper remainder of the topology */
	parent = llc_parent;
	while (parent) {
		int factor = max(1U, (parent->span_weight / imb_span));

		parent->imb_numa_nr = imb * factor;
		parent = safec_sd_parent(parent);
	}
}

static void
init_sched_domain_shared(const struct s_data *d, struct sched_domain *sd, int flags)
{
	struct sched_domain_shared *__safec_nullable sds = NULL;
	struct sched_domain_shared *__safec_nullable sh;
	int cpu;

	/*
	 * Multiple domains can try to claim a shared object like
	 * SD_ASYM_CPUCAPACITY and SD_SHARE_LLC which can alias to
	 * same cpumask_first(sched_domain_span(sd)) CPU and can
	 * cause "nr_idle_scan" to be populated incorrectly during
	 * load balancing.
	 *
	 * Find the first CPU in sched_domain_span(sd) with an
	 * unclaimed domain (!alloc_flags) or where the alloc_flag
	 * matches the requested flag (SD_* flag)
	 *
	 * If the domain only has single CPU, allow temporary overlap
	 * in allocation since the domains will be degenerated later.
	 */
	for_each_cpu(cpu, safec_sd_span(sd)) {
		sds = __s_data_sds_get(d, cpu);
		if (!sds)
			continue;

		if (!sds->alloc_flags ||
		    sd->span_weight == 1 ||
		    sds->alloc_flags == flags) {
			sds->alloc_flags = flags;
			safec_sd_set_shared(sd, sds);
			break;
		}
	}

	/*
	 * Use the sd_shared corresponding to the last
	 * CPU in the span if none are avaialable.
	 */
	if (!safec_sd_shared(sd)) {
		WARN_ON_ONCE(1);
		if (!sds)
			return;
		safec_sd_set_shared(sd, sds);
	}
	sh = safec_sd_shared(sd);
	if (!sh)
		return;

	/*
	 * nr_busy_cpus is consumed only by the NOHZ kick path via
	 * sd_balance_shared; on the asym-capacity path it is initialized but
	 * never read.
	 */
	atomic_set(&sh->nr_busy_cpus, sd->span_weight);
	atomic_inc(&sh->ref);
}

__unsafe static __always_inline void
__ksc_init_sd_shared(const struct s_data *d, const struct sched_domain *sd,
		       int flags)
{
	init_sched_domain_shared(d, (struct sched_domain *)sd, flags);
}

/*
 * For asymmetric CPU capacity, attach sched_domain_shared on the innermost
 * SD_ASYM_CPUCAPACITY_FULL ancestor of @cpu's base domain when that ancestor is
 * not an overlapping NUMA-built domain (then LLC should claim shared).
 *
 * A CPU may lack any FULL ancestor (e.g., exclusive cpuset symmetric island),
 * then LLC must claim shared instead.
 *
 * Note: SD_ASYM_CPUCAPACITY_FULL is only set when all CPU capacity values
 * are present in the domain span, so the asym domain we attach to cannot
 * degenerate into a single-capacity group. The relevant edge cases are instead
 * covered by the caveats above.
 *
 * Return true if this CPU's asym path claimed sd->shared, false otherwise.
 */
static bool claim_asym_sched_domain_shared(struct s_data *d, int cpu)
{
	struct sched_domain *__safec_nullable sd = __s_data_sd_get(d, cpu);
	struct sched_domain *__safec_nullable sd_asym;

	if (!sd)
		return false;

	sd_asym = sd;
	while (sd_asym && !(sd_asym->flags & SD_ASYM_CPUCAPACITY_FULL))
		sd_asym = safec_sd_parent(sd_asym);

	if (!sd_asym || (sd_asym->flags & SD_NUMA))
		return false;

	__ksc_init_sd_shared(d, sd_asym, SD_ASYM_CPUCAPACITY);
	return true;
}

static int __sched_domains_alloc_llc_id(void)
	_Requires(&safec_sched_domains_lock)
{
	int lid, max;

	lockdep_assert_held(&sched_domains_mutex);

	lid = cpumask_first_zero(sched_domains_llc_id_allocmask);
	/*
	 * llc_id space should never grow larger than the
	 * possible number of CPUs in the system.
	 */
	if (lid >= nr_cpu_ids)
		return -1;

	__cpumask_set_cpu(lid, sched_domains_llc_id_allocmask);
	max = cpumask_last(sched_domains_llc_id_allocmask);
	if (max > max_lid)
		max_lid = max;

	return lid;
}

static void __sched_domains_free_llc_id(int cpu)
	_Requires(&safec_sched_domains_lock)
{
	int i, lid, max;

	lockdep_assert_held(&sched_domains_mutex);

	lid = safec_sd_llc_id_get(cpu);
	if (lid == -1 || lid >= nr_cpu_ids)
		return;

	safec_sd_llc_id_set(cpu, -1);

	for_each_cpu(i, safec_llc_mask(cpu)) {
		/* An online CPU owns the llc_id. */
		if (safec_sd_llc_id_get(i) == lid)
			return;
	}

	__cpumask_clear_cpu(lid, sched_domains_llc_id_allocmask);

	max = cpumask_last(sched_domains_llc_id_allocmask);
	/* shrink max lid to save memory */
	if (max < max_lid)
		max_lid = max;
}

void sched_domains_free_llc_id(int cpu)
{
	safec_sched_domains_lock_acquire();
	__sched_domains_free_llc_id(cpu);
	safec_sched_domains_lock_release();
}

static inline void
safec_attach_s_data_domain(struct s_data *d, int cpu)
	_Requires(&safec_sched_domains_lock)
{
	__unsafe {
		cpu_attach_domain(__s_data_sd_get(d, cpu), d->rd, cpu);
	}
}

/*
 * Build sched domains for a given set of CPUs and attach the sched domains
 * to the individual CPUs
 */
static int
build_sched_domains(const struct cpumask *cpu_map,
		    struct sched_domain_attr *__safec_nullable attr,
		    bool *multi_llcs)
	_Requires(&safec_sched_domains_lock)
{
	enum s_alloc alloc_state = sa_none;
	bool has_multi_llcs = false;
	struct sched_domain *__safec_nullable sd;
	struct s_data d;
	struct rq *rq = 0;
	int i, ret = -ENOMEM;
	bool has_asym = false;
	bool has_cluster = false;

	if (WARN_ON(cpumask_empty(cpu_map)))
		goto error;

	alloc_state = __visit_domain_allocation_hell(&d, cpu_map);
	if (alloc_state != sa_rootdomain)
		goto error;
	if (!__s_data_has_sd(&d) || !__s_data_has_rd(&d)) {
		WARN_ON_ONCE(1);
		goto error;
	}

	/* Set up domains for CPUs specified by the cpu_map: */
	for_each_cpu(i, cpu_map) {
		struct sched_domain_topology_level *tl;
		int lid;

		sd = NULL;
		for_each_sd_topology(tl) {

			sd = build_sched_domain(tl, cpu_map, attr, sd, i);
			if (!sd) {
				WARN_ON_ONCE(1);
				goto error;
			}

			has_asym |= sd->flags & SD_ASYM_CPUCAPACITY;

			if (tl == __safec_topology_head())
				__s_data_sd_set(&d, i, sd);
			if (cpumask_equal(cpu_map, safec_sd_span(sd)))
				break;
		}

		lid = safec_sd_llc_id_get(i);
		if (lid == -1) {
			/* try to reuse the llc_id of its siblings */
			for (int j = cpumask_first(safec_llc_mask(i));
			     j < nr_cpu_ids;
			     j = cpumask_next(j, safec_llc_mask(i))) {
				if (i == j)
					continue;

				lid = safec_sd_llc_id_get(j);

				if (lid != -1) {
					safec_sd_llc_id_set(i, lid);

					break;
				}
			}

			/* a new LLC is detected */
			if (lid == -1)
				safec_sd_llc_id_set(i, __sched_domains_alloc_llc_id());
		}
	}

	if (WARN_ON(!topology_span_sane(cpu_map)))
		goto error;

	/* Build the groups for the domains */
	for_each_cpu(i, cpu_map) {
		for (sd = __s_data_sd_get(&d, i); sd; sd = safec_sd_parent(sd)) {
			sd->span_weight = cpumask_weight(safec_sd_span(sd));
			if (sd->flags & SD_NUMA) {
				if (build_overlap_sched_groups(sd, i))
					goto error;
			} else {
				if (build_sched_groups(sd, i))
					goto error;
			}
		}
	}

	for_each_cpu(i, cpu_map) {
		if (has_asym)
			claim_asym_sched_domain_shared(&d, i);

		sd = __s_data_sd_get(&d, i);
		if (!sd)
			continue;

		/* First, find the topmost SD_SHARE_LLC domain */
		while (sd) {
			struct sched_domain *__safec_nullable p = safec_sd_parent(sd);

			if (!p || !(p->flags & SD_SHARE_LLC))
				break;
			sd = p;
		}

		if (sd->flags & SD_SHARE_LLC) {
			/*
			 * The asym path above may have claimed a shared object
			 * on this very domain; claiming it again overwrites
			 * sd->shared and leaks the first reference.
			 */
			if (!safec_sd_shared(sd))
				__ksc_init_sd_shared(&d, sd, SD_SHARE_LLC);

			/*
			 * In presence of higher domains, adjust the
			 * NUMA imbalance stats for the hierarchy.
			 */
			if (safec_sd_parent(sd)) {
				if (IS_ENABLED(CONFIG_NUMA))
					adjust_numa_imbalance(sd);

				if (sd_in_multi_llcs(sd))
					has_multi_llcs = true;
			}
		}
	}

	/* Calculate CPU capacity for physical packages and nodes */
	for (i = nr_cpumask_bits-1; i >= 0; i--) {
		if (!cpumask_test_cpu(i, cpu_map))
			continue;

		claim_allocations(i, &d);

		for (sd = __s_data_sd_get(&d, i); sd; sd = safec_sd_parent(sd))
			init_sched_groups_capacity(i, sd);
	}

	alloc_sd_llc(cpu_map, &d);

	/* Attach the domains */
	rcu_read_lock();
	for_each_cpu(i, cpu_map) {
		rq = cpu_rq(i);
		safec_attach_s_data_domain(&d, i);

		if (safec_has_lowest_flag_domain(i, SD_CLUSTER))
			has_cluster = true;
	}
	rcu_read_unlock();

	if (has_asym)
		static_branch_inc_cpuslocked(&sched_asym_cpucapacity);

	if (has_cluster)
		static_branch_inc_cpuslocked(&sched_cluster_active);

	if (rq && sched_debug_verbose)
		pr_info("root domain span: %*pbl\n", cpumask_pr_args(cpu_map));

	ret = 0;
error:
	*multi_llcs = has_multi_llcs;
	__free_domain_allocs(&d, alloc_state, cpu_map);

	return ret;
}

/* Current sched domains: */
#ifdef __SAFE_C__
static _Atomic int			ndoms_cur;
struct safec_doms_cur_box {
	cpumask_var_t *_Unchecked __safec_nullable ptr;
};
struct safec_dattr_cur_box {
	struct sched_domain_attr *_Unchecked __safec_nullable ptr;
};
__unsafe static struct safec_doms_cur_box __safec_doms_cur_box;
__unsafe static struct safec_dattr_cur_box __safec_dattr_cur_box;

__unsafe static __always_inline cpumask_var_t *__safec_nullable __bidi_indexable
__ksc_doms_cur_get(int count)
{
	if (!__safec_doms_cur_box.ptr)
		return 0;
	return __unsafe_forge_bidi_indexable(cpumask_var_t *__safec_nullable,
					     __safec_doms_cur_box.ptr,
					     (unsigned long)count * sizeof(cpumask_var_t));
}

__unsafe static __always_inline void
__ksc_doms_cur_set(cpumask_var_t *__safec_nullable p)
{
	__safec_doms_cur_box.ptr = __unsafe_forge_single(
		cpumask_var_t *_Unchecked __safec_nullable, p);
}

__unsafe static __always_inline struct sched_domain_attr *__safec_nullable
__ksc_dattr_cur_get(void)
{
	return __unsafe_forge_single(struct sched_domain_attr *__safec_nullable,
				     __safec_dattr_cur_box.ptr);
}

__unsafe static __always_inline void
__ksc_dattr_cur_set(struct sched_domain_attr *__safec_nullable p)
{
	__safec_dattr_cur_box.ptr = __unsafe_forge_single(
		struct sched_domain_attr *_Unchecked __safec_nullable, p);
}

static __always_inline bool
safec_doms_cur_active(const struct safec_doms_cur_box *box)
{
	return !!box->ptr;
}

__unsafe static __always_inline const struct cpumask *
safec_doms_cur_mask(const struct safec_doms_cur_box *box, int idx)
{
	cpumask_var_t *arr = (cpumask_var_t *)box->ptr;

	return arr[idx];
}
#else
static cpumask_var_t			*doms_cur;

/* Number of sched domains in 'doms_cur': */
static _Atomic int			ndoms_cur;

/* Attributes of custom domains in 'doms_cur' */
static struct sched_domain_attr		*dattr_cur;
#endif

/*
 * Special case: If a kmalloc() of a doms_cur partition (array of
 * cpumask) fails, then fallback to a single sched domain,
 * as determined by the single cpumask fallback_doms.
 */
static cpumask_var_t			fallback_doms _Guarded_by(safec_sched_domains_lock);

/*
 * arch_update_cpu_topology lets virtualized architectures update the
 * CPU core maps. It is supposed to return 1 if the topology changed
 * or 0 if it stayed the same.
 */
#if !defined(__SAFE_C__) || !defined(CONFIG_X86) || !defined(CONFIG_SMP)
int
#ifndef __SAFE_C__
__weak
#endif
arch_update_cpu_topology(void)
{
	return 0;
}
#endif

__unsafe cpumask_var_t *__safec_nullable __safec_counted_by_or_null(ndoms)
alloc_sched_domains(unsigned int ndoms)
{
	unsigned int i;
	cpumask_var_t *__safec_nullable __bidi_indexable doms;

	doms = kmalloc_objs(*doms, ndoms);
	if (!doms)
		return 0;
	for (i = 0; i < ndoms; i++) {
		if (!alloc_cpumask_var(&doms[i], GFP_KERNEL)) {
			free_sched_domains(doms, i);
			return 0;
		}
	}
	return doms;
}

#ifdef __SAFE_C__
__unsafe static inline cpumask_var_t *__safec_nullable __bidi_indexable
safec_alloc_doms_1_for_box(struct safec_doms_cur_box *box)
{
	return alloc_sched_domains(1);
}

__unsafe static inline cpumask_var_t *__bidi_indexable
safec_fallback_doms_for_box(struct safec_doms_cur_box *box)
{
	return __unsafe_forge_bidi_indexable(cpumask_var_t *__bidi_indexable,
					     &fallback_doms,
					     sizeof(fallback_doms));
}

__unsafe static inline void
safec_doms_cur_commit(int old_n,
		      cpumask_var_t *__safec_nullable __bidi_indexable new_doms,
		      struct sched_domain_attr *__safec_nullable new_dattr)
{
	cpumask_var_t *__safec_nullable __bidi_indexable cur_doms =
		__ksc_doms_cur_get(old_n);
	struct sched_domain_attr *__safec_nullable cur_dattr =
		__ksc_dattr_cur_get();

	if (cur_doms && cur_doms != &fallback_doms)
		free_sched_domains(cur_doms, old_n);

	kfree(cur_dattr);
	__ksc_dattr_cur_set(new_dattr);
	__ksc_doms_cur_set(new_doms);
}
#endif

#ifdef __SAFE_C__
void free_sched_domains(cpumask_var_t *__safec_nullable __counted_by_or_null(ndoms) doms,
			unsigned int ndoms)
#else
void free_sched_domains(cpumask_var_t doms[], unsigned int ndoms)
#endif
{
	unsigned int i;
	if (!doms)
		return;
	for (i = 0; i < ndoms; i++)
		free_cpumask_var(doms[i]);
	kfree(doms);
}

/*
 * Set up scheduler domains and groups.  For now this just excludes isolated
 * CPUs, but could be used to exclude other special cases in the future.
 */
int __init sched_init_domains(const struct cpumask *cpu_map)
{
	bool multi_llcs;
	int err;

	safec_sched_domains_init_assume_lock();
	zalloc_cpumask_var(&sched_domains_llc_id_allocmask, GFP_KERNEL);
	zalloc_cpumask_var(&sched_domains_tmpmask, GFP_KERNEL);
	zalloc_cpumask_var(&sched_domains_tmpmask2, GFP_KERNEL);
	zalloc_cpumask_var(&fallback_doms, GFP_KERNEL);

	arch_update_cpu_topology();
	asym_cpu_capacity_scan();
#ifdef __SAFE_C__
	{
		cpumask_var_t *__safec_nullable __bidi_indexable maybe_doms =
			safec_alloc_doms_1_for_box(&__safec_doms_cur_box);
		cpumask_var_t *__bidi_indexable init_doms =
			safec_fallback_doms_for_box(&__safec_doms_cur_box);

		if (maybe_doms)
			init_doms = maybe_doms;
		__unsafe {
			__ksc_doms_cur_set(init_doms);
		}
		ndoms_cur = 1;
		cpumask_and(init_doms[0], cpu_map, safec_housekeeping_domain_cpumask());
		err = build_sched_domains(init_doms[0], 0, &multi_llcs);
	}
#else
	ndoms_cur = 1;
	doms_cur = alloc_sched_domains(ndoms_cur);
	if (!doms_cur)
		doms_cur = &fallback_doms;
	cpumask_and(doms_cur[0], cpu_map, housekeeping_cpumask(HK_TYPE_DOMAIN));
	err = build_sched_domains(doms_cur[0], NULL, &multi_llcs);
#endif
	safec_sched_domains_init_drop_lock();
	if (!err)
		sched_cache_set(multi_llcs);

	return err;
}

/*
 * Detach sched domains from a group of CPUs specified in cpu_map
 * These CPUs will now be attached to the NULL domain
 */
static void detach_destroy_domains(const struct cpumask *cpu_map)
	_Requires(&safec_sched_domains_lock)
{
	unsigned int cpu = cpumask_any(cpu_map);
	bool has_cluster = false;
	int i;

	if (safec_has_sd_asym_cpucapacity(cpu))
		static_branch_dec_cpuslocked(&sched_asym_cpucapacity);

	if (static_branch_unlikely(&sched_cluster_active)) {
		rcu_read_lock();
		for_each_cpu(i, cpu_map) {
			if (safec_has_lowest_flag_domain(i, SD_CLUSTER)) {
				has_cluster = true;
				break;
			}
		}
		rcu_read_unlock();

		if (has_cluster)
			static_branch_dec_cpuslocked(&sched_cluster_active);
	}

	rcu_read_lock();
	for_each_cpu(i, cpu_map)
		cpu_attach_domain(NULL, &def_root_domain, i);
	rcu_read_unlock();
}

#ifdef __SAFE_C__
__unsafe static inline struct sched_domain_attr *
sched_dattr_at(struct sched_domain_attr *__safec_nullable arr, int idx)
{
	if (!arr)
		return 0;
	return __unsafe_forge_single(struct sched_domain_attr *,
				     (unsigned long)arr +
				     (unsigned long)idx * sizeof(*arr));
}
#else
static inline struct sched_domain_attr *
sched_dattr_at(struct sched_domain_attr *arr, int idx)
{
	return arr ? (arr + idx) : NULL;
}
#endif

/* handle null as "default" */
static int dattrs_equal(struct sched_domain_attr *__safec_nullable cur, int idx_cur,
			struct sched_domain_attr *__safec_nullable new, int idx_new)
{
	struct sched_domain_attr *__safec_nullable cur_i = sched_dattr_at(cur, idx_cur);
	struct sched_domain_attr *__safec_nullable new_i = sched_dattr_at(new, idx_new);
	struct sched_domain_attr tmp;

	/* Fast path: */
	if (!new && !cur)
		return 1;

	tmp = SD_ATTR_INIT;
	if (cur_i && new_i)
		return !memcmp(cur_i, new_i, sizeof(struct sched_domain_attr));
	if (cur_i)
		return !memcmp(cur_i, &tmp, sizeof(struct sched_domain_attr));
	if (new_i)
		return !memcmp(&tmp, new_i, sizeof(struct sched_domain_attr));
	return 1;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
safec_cur_dattrs_equal(const struct safec_dattr_cur_box *box, int idx_cur,
		       struct sched_domain_attr *__safec_nullable new, int idx_new)
{
	return dattrs_equal(__unsafe_forge_single(struct sched_domain_attr *__safec_nullable,
						  box->ptr),
			    idx_cur, new, idx_new);
}

static void partition_sched_domains_locked(int ndoms_new,
					   cpumask_var_t *__safec_nullable __counted_by_or_null(ndoms_new) doms_new,
					   struct sched_domain_attr *__safec_nullable dattr_new)
	_Requires(&safec_sched_domains_lock)
#else
static void partition_sched_domains_locked(int ndoms_new, cpumask_var_t doms_new[],
				    struct sched_domain_attr *dattr_new)
	_Requires(&safec_sched_domains_lock)
#endif
{
	bool __maybe_unused has_eas = false;
	bool has_multi_llcs = false, multi_llcs;
	int i, j, n;
	int new_topology;
	cpumask_var_t *__safec_nullable __bidi_indexable doms = doms_new;

	lockdep_assert_held(&sched_domains_mutex);

	/* Let the architecture update CPU core mappings: */
	new_topology = arch_update_cpu_topology();
	/* Trigger rebuilding CPU capacity asymmetry data */
	if (new_topology)
		asym_cpu_capacity_scan();

	if (!doms) {
		WARN_ON_ONCE(dattr_new);
		n = 0;
#ifdef __SAFE_C__
		doms = safec_alloc_doms_1_for_box(&__safec_doms_cur_box);
#else
		doms = alloc_sched_domains(1);
#endif
		if (doms) {
			n = 1;
			cpumask_and(doms[0], cpu_active_mask,
				    safec_housekeeping_domain_cpumask());
		}
	} else {
		n = ndoms_new;
	}

#ifdef __SAFE_C__
	{
		cpumask_var_t *__bidi_indexable final_doms =
			safec_fallback_doms_for_box(&__safec_doms_cur_box);
		bool has_cur = safec_doms_cur_active(&__safec_doms_cur_box);
		int cur_n = ndoms_cur;

		/* Destroy deleted domains: */
		if (has_cur) {
			for (i = 0; i < cur_n; i++) {
				const struct cpumask *cur_mask =
					safec_doms_cur_mask(&__safec_doms_cur_box, i);

				if (doms) {
					for (j = 0; j < n && !new_topology; j++) {
						if (cpumask_equal(cur_mask, doms[j]) &&
						    safec_cur_dattrs_equal(&__safec_dattr_cur_box, i, dattr_new, j))
							goto match1;
					}
				}
				/* No match - a current sched domain not in new doms[] */
				detach_destroy_domains(cur_mask);
match1:
				;
			}
		}

		n = cur_n;
		if (doms) {
			final_doms = doms;
		} else {
			n = 0;
			cpumask_and(final_doms[0], cpu_active_mask,
				    safec_housekeeping_domain_cpumask());
		}

		/* Build new domains: */
		for (i = 0; i < ndoms_new; i++) {
			if (has_cur) {
				for (j = 0; j < n && !new_topology; j++) {
					const struct cpumask *cur_mask =
						safec_doms_cur_mask(&__safec_doms_cur_box, j);

					if (cpumask_equal(final_doms[i], cur_mask) &&
					    safec_cur_dattrs_equal(&__safec_dattr_cur_box, j, dattr_new, i)) {
						struct sched_domain *__safec_nullable sd;
						int cpu = cpumask_first(cur_mask);

						rcu_read_lock();
						sd = safec_rq_deref_sd(cpu_rq(cpu));
						while (sd) {
							struct sched_domain *__safec_nullable p =
								safec_sd_parent(sd);

							if (!p || !(p->flags & SD_SHARE_LLC))
								break;
							sd = p;
						}
						if (sd && (sd->flags & SD_SHARE_LLC) &&
						    safec_sd_parent(sd) &&
						    sd_in_multi_llcs(sd))
							has_multi_llcs = true;
						rcu_read_unlock();
						goto match2;
					}
				}
			}
			/* No match - add a new doms */
			build_sched_domains(final_doms[i], sched_dattr_at(dattr_new, i),
					    &multi_llcs);
			has_multi_llcs |= multi_llcs;
match2:
			;
		}
		sched_cache_set(has_multi_llcs);

#if defined(CONFIG_ENERGY_MODEL) && defined(CONFIG_CPU_FREQ_GOV_SCHEDUTIL)
		/* Build perf domains: */
		for (i = 0; i < ndoms_new; i++) {
			if (has_cur) {
				for (j = 0; j < n && !sched_energy_update; j++) {
					const struct cpumask *cur_mask =
						safec_doms_cur_mask(&__safec_doms_cur_box, j);

					if (cpumask_equal(final_doms[i], cur_mask) &&
					    cpu_rq(cpumask_first(cur_mask))->rd->pd) {
						has_eas = true;
						goto match3;
					}
				}
			}
			/* No match - add perf domains for a new rd */
			has_eas |= build_perf_domains(final_doms[i]);
match3:
			;
		}
		sched_energy_set(has_eas);
#endif

		/* Remember the new sched domains: */
		safec_doms_cur_commit(cur_n, final_doms, dattr_new);
		ndoms_cur = ndoms_new;
	}
#else
	/* Destroy deleted domains: */
	if (doms_cur) {
		for (i = 0; i < ndoms_cur; i++) {
			if (doms) {
				for (j = 0; j < n && !new_topology; j++) {
					if (cpumask_equal(doms_cur[i], doms[j]) &&
					    dattrs_equal(dattr_cur, i, dattr_new, j))
						goto match1;
				}
			}
			/* No match - a current sched domain not in new doms[] */
			detach_destroy_domains(doms_cur[i]);
match1:
			;
		}
	}

	n = ndoms_cur;
	if (!doms) {
		n = 0;
		doms = &fallback_doms;
		cpumask_and(doms[0], cpu_active_mask,
			    housekeeping_cpumask(HK_TYPE_DOMAIN));
	}

	/* Build new domains: */
	for (i = 0; i < ndoms_new; i++) {
		if (doms_cur) {
			for (j = 0; j < n && !new_topology; j++) {
				if (cpumask_equal(doms[i], doms_cur[j]) &&
				    dattrs_equal(dattr_new, i, dattr_cur, j)) {
					struct sched_domain *__safec_nullable sd;
					int cpu = cpumask_first(doms_cur[j]);

					guard(rcu)();
					sd = rcu_dereference(cpu_rq(cpu)->sd);
					while (sd) {
						struct sched_domain *__safec_nullable p = sd->parent;

						if (!p || !(p->flags & SD_SHARE_LLC))
							break;
						sd = p;
					}
					if (sd && (sd->flags & SD_SHARE_LLC) && sd->parent &&
					    sd_in_multi_llcs(sd))
						has_multi_llcs = true;
					goto match2;
				}
			}
		}
		/* No match - add a new doms */
		build_sched_domains(doms[i], sched_dattr_at(dattr_new, i),
				    &multi_llcs);
		has_multi_llcs |= multi_llcs;
match2:
		;
	}
	sched_cache_set(has_multi_llcs);

#if defined(CONFIG_ENERGY_MODEL) && defined(CONFIG_CPU_FREQ_GOV_SCHEDUTIL)
	/* Build perf domains: */
	for (i = 0; i < ndoms_new; i++) {
		if (doms_cur) {
			for (j = 0; j < n && !sched_energy_update; j++) {
				if (cpumask_equal(doms[i], doms_cur[j]) &&
				    cpu_rq(cpumask_first(doms_cur[j]))->rd->pd) {
					has_eas = true;
					goto match3;
				}
			}
		}
		/* No match - add perf domains for a new rd */
		has_eas |= build_perf_domains(doms[i]);
match3:
		;
	}
	sched_energy_set(has_eas);
#endif

	/* Remember the new sched domains: */
	if (doms_cur && doms_cur != &fallback_doms)
		free_sched_domains(doms_cur, ndoms_cur);

	kfree(dattr_cur);
	dattr_cur = dattr_new;
	doms_cur = doms;
	ndoms_cur = ndoms_new;
#endif

	update_sched_domain_debugfs();
	dl_rebuild_rd_accounting();
}

/*
 * Call with hotplug lock held
 */
#ifdef __SAFE_C__
void partition_sched_domains(int ndoms_new,
			     cpumask_var_t *__safec_nullable __counted_by_or_null(ndoms_new) doms_new,
			     struct sched_domain_attr *__safec_nullable dattr_new)
#else
void partition_sched_domains(int ndoms_new, cpumask_var_t doms_new[],
			     struct sched_domain_attr *dattr_new)
#endif
{
	safec_sched_domains_lock_acquire();
	partition_sched_domains_locked(ndoms_new, doms_new, dattr_new);
	safec_sched_domains_lock_release();
}

// SPDX-License-Identifier: GPL-2.0-only
/*
 * Generic pidhash and scalable, time-bounded PID allocator
 *
 * (C) 2002-2003 Nadia Yvette Chambers, IBM
 * (C) 2004 Nadia Yvette Chambers, Oracle
 * (C) 2002-2004 Ingo Molnar, Red Hat
 *
 * pid-structures are backing objects for tasks sharing a given ID to chain
 * against. There is very little to them aside from hashing them and
 * parking tasks using given ID's on a list.
 *
 * The hash is always changed with the tasklist_lock write-acquired,
 * and the hash is only accessed with the tasklist_lock at least
 * read-acquired, so there's no additional SMP locking needed here.
 *
 * We have a list of bitmap pages, which bitmaps represent the PID space.
 * Allocating and freeing PIDs is completely lockless. The worst-case
 * allocation scenario when all but one out of 1 million PIDs possible are
 * allocated already: the scanning of 32 list entries and at most PAGE_SIZE
 * bytes. The typical fastpath is a single successful setbit. Freeing is O(1).
 *
 * Pid namespaces:
 *    (C) 2007 Pavel Emelyanov <xemul@openvz.org>, OpenVZ, SWsoft Inc.
 *    (C) 2007 Sukadev Bhattiprolu <sukadev@us.ibm.com>, IBM
 *     Many thanks to Oleg Nesterov for comments and help
 *
 */

#include <linux/mm.h>
#include <linux/export.h>
#include <linux/slab.h>
#include <linux/init.h>
#include <linux/rculist.h>
#include <linux/memblock.h>
#include <linux/pid_namespace.h>
#include <linux/init_task.h>
#include <linux/syscalls.h>
#include <linux/proc_ns.h>
#include <linux/refcount.h>
#include <linux/anon_inodes.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/idr.h>
#include <linux/pidfs.h>
#include <uapi/linux/pidfd.h>

struct pid init_struct_pid = {
	.count		= REFCOUNT_INIT(1),
	.tasks		= {
		{ .first = NULL },
		{ .first = NULL },
		{ .first = NULL },
	},
	.level		= 0,
	.numbers	= { {
		.nr		= 0,
		.ns		= &init_pid_ns,
	}, }
};

__unsafe static int pid_max_min = RESERVED_PIDS + 1;
__unsafe static int pid_max_max = PID_MAX_LIMIT;

/*
 * PID-map pages start out as NULL, they get allocated upon
 * first use and are never deallocated. This way a low pid_max
 * value does not cause lots of bitmaps to be allocated, but
 * the scheme scales to up to 4 million PIDs, runtime.
 */
struct pid_namespace init_pid_ns = {
	.ns = NS_COMMON_INIT(init_pid_ns),
	.idr = IDR_INIT(init_pid_ns.idr),
	.pid_allocated = PIDNS_ADDING,
	.level = 0,
	.child_reaper = &init_task,
	.user_ns = &init_user_ns,
	.pid_max = PID_MAX_DEFAULT,
#if defined(CONFIG_SYSCTL) && defined(CONFIG_MEMFD_CREATE)
	.memfd_noexec_scope = MEMFD_NOEXEC_SCOPE_EXEC,
#endif
};
EXPORT_SYMBOL_GPL(init_pid_ns);

__unsafe static __cacheline_aligned_in_smp DEFINE_SPINLOCK(pidmap_lock);

__unsafe static __always_inline struct upid *__bidi_indexable
pid_numbers(struct pid *pid)
{
	return __unsafe_forge_bidi_indexable(struct upid *,
		pid->numbers,
		(size_t)(pid->level + 1) * sizeof(struct upid));
}

__unsafe static __always_inline struct pid_namespace *
pid_upid_ns(const struct upid *upid)
{
	return __unsafe_forge_single(struct pid_namespace *, upid->ns);
}

__unsafe static __always_inline void
pid_kmem_free(struct pid_namespace *ns, struct pid *pid)
{
	kmem_cache_free(ns->pid_cachep, pid);
}

__unsafe static __always_inline void pid_release(struct pid *pid)
{
	struct pid_namespace *ns = pid_upid_ns(&pid_numbers(pid)[pid->level]);

	pidfs_free_pid(pid);
	pid_kmem_free(ns, pid);
	put_pid_ns(ns);
}

__unsafe static __always_inline struct pid *
pid_from_rcu(struct rcu_head *rhp)
{
	unsigned long addr = (unsigned long)rhp - offsetof(struct pid, rcu);
	unsigned int level = *(const unsigned int *)__unsafe_forge_single(
		const unsigned int *, addr + offsetof(struct pid, level));

	return __unsafe_forge_bidi_indexable(struct pid *, addr,
		struct_size_t(struct pid, numbers, (size_t)level + 1));
}

__unsafe static __always_inline struct task_struct *__safec_nullable
pid_ns_child_reaper(struct pid_namespace *ns)
{
	return __unsafe_forge_single(struct task_struct *__safec_nullable,
				     READ_ONCE(ns->child_reaper));
}

__unsafe static __always_inline struct user_namespace *
pid_ns_user_ns(const struct pid_namespace *ns)
{
	return __unsafe_forge_single(struct user_namespace *, ns->user_ns);
}

__unsafe static __always_inline struct pid_namespace *__safec_nullable
pid_ns_parent(const struct pid_namespace *ns)
{
	return __unsafe_forge_single(struct pid_namespace *__safec_nullable,
				     ns->parent);
}

__unsafe static __always_inline kuid_t pid_current_euid(void)
{
	return current_euid();
}

__unsafe static __always_inline void pid_bug_on(bool cond)
{
	BUG_ON(cond);
}

void put_pid(struct pid *__safec_nullable pid)
{
	if (!pid)
		return;

	if (refcount_dec_and_test(&pid->count))
		pid_release(pid);
}
EXPORT_SYMBOL_GPL(put_pid);

static void delayed_put_pid(struct rcu_head *rhp)
{
#ifdef __SAFE_C__
	struct pid *pid = pid_from_rcu(rhp);
#else
	struct pid *pid = container_of(rhp, struct pid, rcu);
#endif
	put_pid(pid);
}

void free_pid(struct pid *pid)
{
	int i;
	struct pid_namespace *active_ns;

	lockdep_assert_not_held(&tasklist_lock);

	active_ns = pid_upid_ns(&pid_numbers(pid)[pid->level]);
	ns_ref_active_put(active_ns);

	spin_lock(&pidmap_lock);
	for (i = 0; i <= pid->level; i++) {
		struct upid *upid = pid_numbers(pid) + i;
		struct pid_namespace *ns = pid_upid_ns(upid);
		switch (--ns->pid_allocated) {
		case 2:
		case 1:
			/* When all that is left in the pid namespace
			 * is the reaper wake up the reaper.  The reaper
			 * may be sleeping in zap_pid_ns_processes().
			 */
			{
				struct task_struct *__safec_nullable reaper =
					pid_ns_child_reaper(ns);
				if (reaper)
					wake_up_process(reaper);
			}
			break;
		case PIDNS_ADDING:
			/* Only possible if the 1st fork fails */
			WARN_ON(pid_ns_child_reaper(ns));
			break;
		}

		idr_remove(&ns->idr, upid->nr);
	}
	spin_unlock(&pidmap_lock);

	pidfs_remove_pid(pid);
	call_rcu(&pid->rcu, delayed_put_pid);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct pid *
pid_err_for(const struct pid_namespace *anchor, long err)
{
	return __unsafe_forge_single(struct pid *, ERR_PTR(err));
}
#else
#define pid_err_for(anchor, err) ERR_PTR(err)
#endif

__unsafe static __always_inline struct pid *__safec_nullable
pid_arr_get(struct pid *_Unchecked __safec_nullable *pids, int idx)
{
	struct pid *__single *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(struct pid *__single *, pids,
			PIDTYPE_MAX * sizeof(struct pid *));

	return arr[idx];
}

__unsafe static __always_inline void
pid_arr_set(struct pid *_Unchecked __safec_nullable *pids, int idx,
	    struct pid *__safec_nullable pid)
{
	struct pid *__single *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(struct pid *__single *, pids,
			PIDTYPE_MAX * sizeof(struct pid *));

	arr[idx] = pid;
}

__unsafe static __always_inline void
pid_free_slot(struct pid *_Unchecked __safec_nullable *pids, int idx)
{
	struct pid *__single *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(struct pid *__single *, pids,
			PIDTYPE_MAX * sizeof(struct pid *));
	struct pid *__safec_nullable pid = arr[idx];

	if (pid)
		free_pid(__unsafe_forge_single(struct pid *, pid));
}

void free_pids(struct pid *_Unchecked __safec_nullable *pids)
{
	int tmp;

	/*
	 * This can batch pidmap_lock.
	 */
	for (tmp = PIDTYPE_MAX; --tmp >= 0; )
		pid_free_slot(pids, tmp);
}

__unsafe static __always_inline struct pid *_Owned __safec_nullable
pid_alloc_obj(struct pid_namespace *ns)
{
	void *__single __safec_nullable raw =
		kmem_cache_alloc(ns->pid_cachep, GFP_KERNEL);
	struct pid *__bidi_indexable pid;

	if (!raw)
		return NULL;
	get_pid_ns(ns);
	pid = __unsafe_forge_bidi_indexable(struct pid *, raw,
		struct_size_t(struct pid, numbers, ns->level + 1));
	pid->level = ns->level;
	return __unsafe_forge_single(struct pid *_Owned, pid);
}

__unsafe static __always_inline void
pid_free_owned(struct pid_namespace *ns, struct pid *_Owned pid)
{
	kmem_cache_free(ns->pid_cachep, __unsafe_forge_single(struct pid *, pid));
}

__unsafe static __always_inline void pid_free_failed(struct pid *_Owned pid)
{
	free_pid(__unsafe_forge_single(struct pid *, pid));
}

__unsafe static __always_inline struct pid *
pid_finish_alloc(struct pid_namespace *ns, struct pid *_Owned pid)
{
	return __unsafe_forge_single(struct pid *, pid);
}

__unsafe static __always_inline void
pid_idr_replace_level(struct pid *pid, int level_idx)
{
	struct upid *upid = &pid_numbers(pid)[level_idx];
	struct pid_namespace *upid_ns = pid_upid_ns(upid);

	idr_replace(&upid_ns->idr, pid, upid->nr);
	upid_ns->pid_allocated++;
}

struct pid *alloc_pid(struct pid_namespace *ns,
		      pid_t *__safec_counted_by_or_null(arg_set_tid_size) __safec_nullable arg_set_tid,
		      size_t arg_set_tid_size)
{
	int set_tid[MAX_PID_NS_LEVEL + 1] = {};
	int pid_max[MAX_PID_NS_LEVEL + 1] = {};
	size_t rem_tids = arg_set_tid_size;
#ifdef __SAFE_C__
	struct pid *__single _Owned pid;
#else
	struct pid *__single pid;
#endif
	pid_t *__bidi_indexable __safec_nullable tid_arr = arg_set_tid;
	enum pid_type type;
	int i, nr;
	struct pid_namespace *__safec_nullable tmp;
	struct upid *upid;
	int retval = -ENOMEM;
	bool retried_preload;

	/*
	 * arg_set_tid_size contains the size of the arg_set_tid array. Starting at
	 * the most nested currently active PID namespace it tells alloc_pid()
	 * which PID to set for a process in that most nested PID namespace
	 * up to arg_set_tid_size PID namespaces. It does not have to set the PID
	 * for a process in all nested PID namespaces but arg_set_tid_size must
	 * never be greater than the current ns->level + 1.
	 */
	if (rem_tids > ns->level + 1)
		return pid_err_for(ns, -EINVAL);

	/*
	 * Prep before we take locks:
	 *
	 * 1. allocate and fill in pid struct
	 */
#ifdef __SAFE_C__
	pid = pid_alloc_obj(ns);
	if (!pid)
		return pid_err_for(ns, retval);
#else
	pid = kmem_cache_alloc(ns->pid_cachep, GFP_KERNEL);
	if (!pid)
		return pid_err_for(ns, retval);

	get_pid_ns(ns);
	pid->level = ns->level;
#endif
	refcount_set(&pid->count, 1);
	spin_lock_init(&pid->lock);
	for (type = 0; type < PIDTYPE_MAX; ++type)
		INIT_HLIST_HEAD(&pid->tasks[type]);
	init_waitqueue_head(&pid->wait_pidfd);
	INIT_HLIST_HEAD(&pid->inodes);
	pidfs_prepare_pid(pid);

	/*
	 * 2. perm check checkpoint_restore_ns_capable()
	 *
	 * This stores found pid_max to make sure the used value is the same should
	 * later code need it.
	 */
	for (tmp = ns, i = ns->level; tmp && i >= 0; i--) {
		pid_max[ns->level - i] = READ_ONCE(tmp->pid_max);

		if (rem_tids && tid_arr) {
			int tid = set_tid[ns->level - i] = tid_arr[ns->level - i];

			retval = -EINVAL;
			if (tid < 1 || tid >= pid_max[ns->level - i])
				goto out_abort;
			retval = -EPERM;
			if (!checkpoint_restore_ns_capable(pid_ns_user_ns(tmp)))
				goto out_abort;
			rem_tids--;
		}

		tmp = pid_ns_parent(tmp);
	}

	/*
	 * Prep is done, id allocation goes here:
	 */
	retried_preload = false;
	idr_preload(GFP_KERNEL);
	spin_lock(&pidmap_lock);
	/* For the case when the previous attempt to create init failed */
	if (ns->pid_allocated == PIDNS_ADDING)
		idr_set_cursor(&ns->idr, 0);

	for (tmp = ns, i = ns->level; tmp && i >= 0;) {
		int tid = set_tid[ns->level - i];

		if (tid) {
			nr = idr_alloc(&tmp->idr, NULL, tid,
				       tid + 1, GFP_ATOMIC);
			/*
			 * If ENOSPC is returned it means that the PID is
			 * alreay in use. Return EEXIST in that case.
			 */
			if (nr == -ENOSPC)

				nr = -EEXIST;
		} else {
			int pid_min = 1;
			/*
			 * init really needs pid 1, but after reaching the
			 * maximum wrap back to RESERVED_PIDS
			 */
			if (idr_get_cursor(&tmp->idr) > RESERVED_PIDS)
				pid_min = RESERVED_PIDS;

			/*
			 * Store a null pointer so find_pid_ns does not find
			 * a partially initialized PID (see below).
			 */
			nr = idr_alloc_cyclic(&tmp->idr, NULL, pid_min,
					      pid_max[ns->level - i], GFP_ATOMIC);
			if (nr == -ENOSPC)
				nr = -EAGAIN;
		}

		if (unlikely(nr < 0)) {
			/*
			 * Preload more memory if idr_alloc{,cyclic} failed with -ENOMEM.
			 *
			 * The IDR API only allows us to preload memory for one call, while we may end
			 * up doing several under pidmap_lock with GFP_ATOMIC. The situation may be
			 * salvageable with GFP_KERNEL. But make sure to not loop indefinitely if preload
			 * did not help (the routine unfortunately returns void, so we have no idea
			 * if it got anywhere).
			 *
			 * The lock can be safely dropped and picked up as historically pid allocation
			 * for different namespaces was *not* atomic -- we try to hold on to it the
			 * entire time only for performance reasons.
			 */
			if (nr == -ENOMEM && !retried_preload) {
				spin_unlock(&pidmap_lock);
				idr_preload_end();
				retried_preload = true;
				idr_preload(GFP_KERNEL);
				spin_lock(&pidmap_lock);
				continue;
			}
			retval = nr;
			goto out_free;
		}

		pid_numbers(pid)[i].nr = nr;
		pid_numbers(pid)[i].ns = tmp;
		i--;
		retried_preload = false;

		/*
		 * PID 1 (init) must be created first.
		 */
		if (!pid_ns_child_reaper(tmp) && nr != 1) {
			retval = -EINVAL;
			goto out_free;
		}

		tmp = pid_ns_parent(tmp);
	}

	/*
	 * ENOMEM is not the most obvious choice especially for the case
	 * where the child subreaper has already exited and the pid
	 * namespace denies the creation of any new processes. But ENOMEM
	 * is what we have exposed to userspace for a long time and it is
	 * documented behavior for pid namespaces. So we can't easily
	 * change it even if there were an error code better suited.
	 *
	 * This can't be done earlier because we need to preserve other
	 * error conditions.
	 *
	 * We need this even if copy_process() does the same check. If two
	 * or more tasks from parent namespace try to inject a child into a
	 * dead namespace, one of free_pid() calls from the copy_process()
	 * error path may try to wakeup the possibly freed ns->child_reaper.
	 */
	retval = -ENOMEM;
	for (int level_idx = ns->level; level_idx >= 0; --level_idx) {
		struct upid *level_upid = &pid_numbers(pid)[level_idx];
		struct pid_namespace *upid_ns = pid_upid_ns(level_upid);

		if (unlikely(!(upid_ns->pid_allocated & PIDNS_ADDING)))
			goto out_free;
	}

	for (int level_idx = ns->level; level_idx >= 0; --level_idx) {
		/* Make the PID visible to find_pid_ns. */
		pid_idr_replace_level(pid, level_idx);
	}
	spin_unlock(&pidmap_lock);
	idr_preload_end();
	ns_ref_active_get(ns);

	retval = pidfs_add_pid(pid);
	if (unlikely(retval)) {
#ifdef __SAFE_C__
		pid_free_failed(pid);
#else
		free_pid(pid);
#endif
		return pid_err_for(ns, -ENOMEM);
	}

#ifdef __SAFE_C__
	return pid_finish_alloc(ns, pid);
#else
	return pid;
#endif

out_free:
	while (++i <= ns->level) {
		struct pid_namespace *upid_ns;

		upid = pid_numbers(pid) + i;
		upid_ns = pid_upid_ns(upid);
		idr_remove(&upid_ns->idr, upid->nr);
	}

	spin_unlock(&pidmap_lock);
	idr_preload_end();

out_abort:
	put_pid_ns(ns);
#ifdef __SAFE_C__
	pid_free_owned(ns, pid);
#else
	pid_kmem_free(ns, pid);
#endif
	return pid_err_for(ns, retval);
}

void disable_pid_allocation(struct pid_namespace *ns)
{
	spin_lock(&pidmap_lock);
	ns->pid_allocated &= ~PIDNS_ADDING;
	spin_unlock(&pidmap_lock);
}

__unsafe struct pid *find_pid_ns(int nr, struct pid_namespace *ns)
{
	return idr_find(&ns->idr, nr);
}
EXPORT_SYMBOL_GPL(find_pid_ns);

__unsafe struct pid *find_vpid(int nr)
{
	return find_pid_ns(nr, task_active_pid_ns(current));
}
EXPORT_SYMBOL_GPL(find_vpid);

__unsafe static __always_inline struct pid *task_pid_read(struct task_struct *task, enum pid_type type)
{
	struct pid *raw = (type == PIDTYPE_PID) ?
		task->thread_pid :
		task->signal->pids[type];
	return __unsafe_forge_single(struct pid *, raw);
}

__unsafe static __always_inline struct pid *__safec_nullable task_pid_deref(struct task_struct *task,
						  enum pid_type type)
{
	struct pid *__safec_nullable raw = (type == PIDTYPE_PID) ?
		rcu_dereference(task->thread_pid) :
		rcu_dereference(task->signal->pids[type]);
	return __unsafe_forge_single(struct pid *__safec_nullable, raw);
}

__unsafe static __always_inline void task_pid_write(struct task_struct *task, enum pid_type type,
			   struct pid *__safec_nullable new)
{
	if (type == PIDTYPE_PID)
		WRITE_ONCE(task->thread_pid, new);
	else
		WRITE_ONCE(task->signal->pids[type], new);
}

__unsafe static __always_inline void
pid_attach_task_link(struct task_struct *task, enum pid_type type)
{
	struct pid *pid = task_pid_read(task, type);

	hlist_add_head_rcu(&task->pid_links[type], &pid->tasks[type]);
}

/*
 * attach_pid() must be called with the tasklist_lock write-held.
 */
void attach_pid(struct task_struct *task, enum pid_type type)
{
	lockdep_assert_held_write(&tasklist_lock);

	pid_attach_task_link(task, type);
}

__unsafe static __always_inline void
pid_change_task_link(struct pid *_Unchecked __safec_nullable *pids,
		     struct task_struct *task, enum pid_type type,
		     struct pid *__safec_nullable new)
{
	struct pid *pid = task_pid_read(task, type);
	int tmp;

	hlist_del_rcu(&task->pid_links[type]);
	task_pid_write(task, type, new);

	for (tmp = PIDTYPE_MAX; --tmp >= 0; )
		if (pid_has_task(pid, tmp))
			return;

	WARN_ON(pid_arr_get(pids, type));
	pid_arr_set(pids, type, pid);
}

static void __change_pid(struct pid *_Unchecked __safec_nullable *pids,
			 struct task_struct *task, enum pid_type type,
			 struct pid *__safec_nullable new)
{
	lockdep_assert_held_write(&tasklist_lock);
	pid_change_task_link(pids, task, type, new);
}

void detach_pid(struct pid *_Unchecked __safec_nullable *pids,
		struct task_struct *task, enum pid_type type)
{
	__change_pid(pids, task, type, NULL);
}

void change_pid(struct pid *_Unchecked __safec_nullable *pids,
		struct task_struct *task, enum pid_type type, struct pid *pid)
{
	__change_pid(pids, task, type, pid);
	attach_pid(task, type);
}

__unsafe static __always_inline void
pid_exchange_tids_impl(struct task_struct *left, struct task_struct *right)
{
	struct pid *pid1 = left->thread_pid;
	struct pid *pid2 = right->thread_pid;
	struct hlist_head *head1 = &pid1->tasks[PIDTYPE_PID];
	struct hlist_head *head2 = &pid2->tasks[PIDTYPE_PID];

	/* Swap the single entry tid lists */
	hlists_swap_heads_rcu(head1, head2);

	/* Swap the per task_struct pid */
	rcu_assign_pointer(left->thread_pid, pid2);
	rcu_assign_pointer(right->thread_pid, pid1);

	/* Swap the cached value */
	WRITE_ONCE(left->pid, pid_nr(pid2));
	WRITE_ONCE(right->pid, pid_nr(pid1));
}

void exchange_tids(struct task_struct *left, struct task_struct *right)
{
	lockdep_assert_held_write(&tasklist_lock);
	pid_exchange_tids_impl(left, right);
}

/* transfer_pid is an optimization of attach_pid(new), detach_pid(old) */
void transfer_pid(struct task_struct *old, struct task_struct *new,
			   enum pid_type type)
{
	WARN_ON_ONCE(type == PIDTYPE_PID);
	lockdep_assert_held_write(&tasklist_lock);
	hlist_replace_rcu(&old->pid_links[type], &new->pid_links[type]);
}

__unsafe static __always_inline struct task_struct *__safec_nullable
pid_first_task(struct pid *pid, enum pid_type type)
{
	struct task_struct *result = NULL;
	struct hlist_node *first;

	first = rcu_dereference_check(hlist_first_rcu(&pid->tasks[type]),
				      lockdep_tasklist_lock_is_held());
	if (first) {
		switch (type) {
		case PIDTYPE_PID:
			result = hlist_entry(first, struct task_struct,
					     pid_links[PIDTYPE_PID]);
			break;
		case PIDTYPE_TGID:
			result = hlist_entry(first, struct task_struct,
					     pid_links[PIDTYPE_TGID]);
			break;
		case PIDTYPE_PGID:
			result = hlist_entry(first, struct task_struct,
					     pid_links[PIDTYPE_PGID]);
			break;
		case PIDTYPE_SID:
			result = hlist_entry(first, struct task_struct,
					     pid_links[PIDTYPE_SID]);
			break;
		default:
			break;
		}
	}
	return result;
}

struct task_struct *__safec_nullable
pid_task(struct pid *__safec_nullable pid, enum pid_type type)
{
	if (!pid)
		return 0;
	return pid_first_task(pid, type);
}
EXPORT_SYMBOL(pid_task);

/*
 * Must be called under rcu_read_lock().
 */
struct task_struct *find_task_by_pid_ns(pid_t nr, struct pid_namespace *ns)
{
	RCU_LOCKDEP_WARN(!rcu_read_lock_held(),
			 "find_task_by_pid_ns() needs rcu_read_lock() protection");
	return pid_task(find_pid_ns(nr, ns), PIDTYPE_PID);
}

__unsafe struct task_struct *find_task_by_vpid(pid_t vnr)
{
	return find_task_by_pid_ns(vnr, task_active_pid_ns(current));
}

__unsafe struct task_struct *find_get_task_by_vpid(pid_t nr)
{
	struct task_struct *task;

	rcu_read_lock();
	task = find_task_by_vpid(nr);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();

	return task;
}

struct pid *get_task_pid(struct task_struct *task, enum pid_type type)
{
	struct pid *pid;
	rcu_read_lock();
	pid = get_pid(task_pid_deref(task, type));
	rcu_read_unlock();
	return pid;
}
EXPORT_SYMBOL_GPL(get_task_pid);

__unsafe static __always_inline struct task_struct *
pid_task_nonnull_cast(struct task_struct *__safec_nullable task)
{
	return __unsafe_forge_single(struct task_struct *, (unsigned long)task);
}

struct task_struct *get_pid_task(struct pid *pid, enum pid_type type)
{
	struct task_struct *__safec_nullable result;
	rcu_read_lock();
	result = pid_task(pid, type);
	if (result)
		get_task_struct(result);
	rcu_read_unlock();
#ifdef __SAFE_C__
	return pid_task_nonnull_cast(result);
#else
	return result;
#endif
}
EXPORT_SYMBOL_GPL(get_pid_task);

__unsafe struct pid *find_get_pid(pid_t nr)
{
	struct pid *pid;

	rcu_read_lock();
	pid = get_pid(find_vpid(nr));
	rcu_read_unlock();

	return pid;
}
EXPORT_SYMBOL_GPL(find_get_pid);

pid_t pid_nr_ns(struct pid *pid, struct pid_namespace *ns)
{
	struct upid *upid;
	pid_t nr = 0;

	if (pid && ns && ns->level <= pid->level) {
		upid = &pid_numbers(pid)[ns->level];
		if (upid->ns == ns)
			nr = upid->nr;
	}
	return nr;
}
EXPORT_SYMBOL_GPL(pid_nr_ns);

__unsafe static __always_inline pid_t pid_vnr_impl(struct pid *pid)
{
	return pid_nr_ns(pid, task_active_pid_ns(current));
}

pid_t pid_vnr(struct pid *pid)
{
	return pid_vnr_impl(pid);
}
EXPORT_SYMBOL_GPL(pid_vnr);

__unsafe static __always_inline pid_t
pid_task_nr_ns_impl(struct task_struct *task, enum pid_type type,
		    struct pid_namespace *__safec_nullable ns)
{
	if (!ns)
		ns = task_active_pid_ns(current);
	return pid_nr_ns(task_pid_deref(task, type), ns);
}

pid_t __task_pid_nr_ns(struct task_struct *task, enum pid_type type,
			struct pid_namespace *ns)
{
	pid_t nr = 0;

	rcu_read_lock();
	nr = pid_task_nr_ns_impl(task, type, ns);
	rcu_read_unlock();

	return nr;
}
EXPORT_SYMBOL(__task_pid_nr_ns);

__unsafe static __always_inline struct pid_namespace *
pid_task_active_ns(struct task_struct *tsk)
{
	return __unsafe_forge_single(struct pid_namespace *,
				     (unsigned long)ns_of_pid(task_pid(tsk)));
}

struct pid_namespace *task_active_pid_ns(struct task_struct *tsk)
{
	return pid_task_active_ns(tsk);
}
EXPORT_SYMBOL_GPL(task_active_pid_ns);

/*
 * Used by proc to find the first pid that is greater than or equal to nr.
 *
 * If there is a pid at nr this function is exactly the same as find_pid_ns.
 */
__unsafe struct pid *find_ge_pid(int nr, struct pid_namespace *ns)
{
	return idr_get_next(&ns->idr, &nr);
}
EXPORT_SYMBOL_GPL(find_ge_pid);

__unsafe struct pid *pidfd_get_pid(unsigned int fd, unsigned int *flags)
{
	CLASS(fd, f)(fd);
	struct pid *pid;

	if (fd_empty(f)) {
#ifdef __SAFE_C__
		return __unsafe_forge_single(struct pid *, ERR_PTR(-EBADF));
#else
		return ERR_PTR(-EBADF);
#endif
	}

	pid = pidfd_pid(fd_file(f));
	if (!IS_ERR(pid)) {
		get_pid(pid);
		*flags = fd_file(f)->f_flags;
	}
	return pid;
}

/**
 * pidfd_get_task() - Get the task associated with a pidfd
 *
 * @pidfd: pidfd for which to get the task
 * @flags: flags associated with this pidfd
 *
 * Return the task associated with @pidfd. The function takes a reference on
 * the returned task. The caller is responsible for releasing that reference.
 *
 * Return: On success, the task_struct associated with the pidfd.
 *	   On error, a negative errno number will be returned.
 */
__unsafe struct task_struct *pidfd_get_task(int pidfd, unsigned int *flags)
{
	unsigned int f_flags = 0;
	struct pid *pid;
	struct task_struct *task;
	enum pid_type type;

	switch (pidfd) {
	case  PIDFD_SELF_THREAD:
		type = PIDTYPE_PID;
		pid = get_task_pid(current, type);
		break;
	case  PIDFD_SELF_THREAD_GROUP:
		type = PIDTYPE_TGID;
		pid = get_task_pid(current, type);
		break;
	default:
		pid = pidfd_get_pid(pidfd, &f_flags);
		if (IS_ERR(pid))
			return __unsafe_forge_single(struct task_struct *,
						     ERR_CAST(pid));
		type = PIDTYPE_TGID;
		break;
	}

	task = get_pid_task(pid, type);
	put_pid(pid);
	if (!task)
		return __unsafe_forge_single(struct task_struct *,
					     ERR_PTR(-ESRCH));

	*flags = f_flags;
	return task;
}

/**
 * pidfd_create() - Create a new pid file descriptor.
 *
 * @pid:   struct pid that the pidfd will reference
 * @flags: flags to pass
 *
 * This creates a new pid file descriptor with the O_CLOEXEC flag set.
 *
 * Note, that this function can only be called after the fd table has
 * been unshared to avoid leaking the pidfd to the new process.
 *
 * This symbol should not be explicitly exported to loadable modules.
 *
 * Return: On success, a cloexec pidfd is returned.
 *         On error, a negative errno number will be returned.
 */
__unsafe static int pidfd_create(struct pid *pid, unsigned int flags)
{
	int pidfd;
	struct file *__single pidfd_file;

	pidfd = pidfd_prepare(pid, flags, &pidfd_file);
	if (pidfd < 0)
		return pidfd;

	fd_install(pidfd, pidfd_file);
	return pidfd;
}

/**
 * sys_pidfd_open() - Open new pid file descriptor.
 *
 * @pid:   pid for which to retrieve a pidfd
 * @flags: flags to pass
 *
 * This creates a new pid file descriptor with the O_CLOEXEC flag set for
 * the task identified by @pid. Without PIDFD_THREAD flag the target task
 * must be a thread-group leader.
 *
 * Return: On success, a cloexec pidfd is returned.
 *         On error, a negative errno number will be returned.
 */
__unsafe static __always_inline int pid_do_pidfd_open(pid_t pid, unsigned int flags)
{
	int fd;
	struct pid *p;

	if (flags & ~(PIDFD_NONBLOCK | PIDFD_THREAD))
		return -EINVAL;

	if (pid <= 0)
		return -EINVAL;

	p = find_get_pid(pid);
	if (!p)
		return -ESRCH;

	fd = pidfd_create(p, flags);

	put_pid(p);
	return fd;
}

SYSCALL_DEFINE2(pidfd_open, pid_t, pid, unsigned int, flags)
{
	return pid_do_pidfd_open(pid, flags);
}

#ifdef CONFIG_SYSCTL
__unsafe static __always_inline struct ctl_table_set *
pid_current_set_for_root(struct ctl_table_root *anchor)
{
	return &task_active_pid_ns(current)->set;
}

__unsafe static __always_inline struct ctl_table_set *
pid_current_set_for_set(struct ctl_table_set *anchor)
{
	return &task_active_pid_ns(current)->set;
}

static struct ctl_table_set *pid_table_root_lookup(struct ctl_table_root *root)
{
	return pid_current_set_for_root(root);
}

static int set_is_seen(struct ctl_table_set *set)
{
	return pid_current_set_for_set(set) == set;
}

__unsafe static __always_inline struct pid_namespace *
pid_header_to_ns(struct ctl_table_header *head)
{
	return container_of(head->set, struct pid_namespace, set);
}

static int pid_table_root_permissions(struct ctl_table_header *head,
				      const struct ctl_table *table)
{
	struct pid_namespace *pidns = pid_header_to_ns(head);
	struct user_namespace *user_ns = pid_ns_user_ns(pidns);
	int mode = table->mode;

	if (ns_capable_noaudit(user_ns, CAP_SYS_ADMIN) ||
	    uid_eq(pid_current_euid(), make_kuid(user_ns, 0)))
		mode = (mode & S_IRWXU) >> 6;
	else if (in_egroup_p(make_kgid(user_ns, 0)))
		mode = (mode & S_IRWXG) >> 3;
	else
		mode = mode & S_IROTH;
	return (mode << 6) | (mode << 3) | mode;
}

static void pid_table_root_set_ownership(struct ctl_table_header *head,
					 kuid_t *uid, kgid_t *gid)
{
	struct pid_namespace *pidns = pid_header_to_ns(head);
	struct user_namespace *user_ns = pid_ns_user_ns(pidns);
	kuid_t ns_root_uid;
	kgid_t ns_root_gid;

	ns_root_uid = make_kuid(user_ns, 0);
	if (uid_valid(ns_root_uid))
		*uid = ns_root_uid;

	ns_root_gid = make_kgid(user_ns, 0);
	if (gid_valid(ns_root_gid))
		*gid = ns_root_gid;
}

__unsafe static struct ctl_table_root pid_table_root = {
	.lookup		= pid_table_root_lookup,
	.permissions	= pid_table_root_permissions,
	.set_ownership	= pid_table_root_set_ownership,
};

static const struct ctl_table pid_table[] = {
	{
		.procname	= "pid_max",
		.data		= &init_pid_ns.pid_max,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= &pid_max_min,
		.extra2		= &pid_max_max,
	},
};
#endif

#ifdef CONFIG_SYSCTL
__unsafe static __always_inline int
pid_register_ns_sysctls_impl(struct pid_namespace *pidns)
{
	struct ctl_table *tbl = kmemdup(pid_table, sizeof(pid_table), GFP_KERNEL);

	if (!tbl)
		return -ENOMEM;
	tbl->data = &pidns->pid_max;
	pidns->pid_max = min(pid_max_max, max_t(int, pidns->pid_max,
			     PIDS_PER_CPU_DEFAULT * num_possible_cpus()));

	pidns->sysctls = __register_sysctl_table(&pidns->set, "kernel", tbl,
						 ARRAY_SIZE(pid_table));
	if (!pidns->sysctls) {
		kfree(tbl);
		retire_sysctl_set(&pidns->set);
		return -ENOMEM;
	}
	return 0;
}

__unsafe static __always_inline void
pid_unregister_ns_sysctls_impl(struct pid_namespace *pidns)
{
	struct ctl_table_header *hdr = pidns->sysctls;
	const struct ctl_table *tbl = hdr->ctl_table_arg;

	unregister_sysctl_table(hdr);
	retire_sysctl_set(&pidns->set);
	kfree(tbl);
}
#endif

int register_pidns_sysctls(struct pid_namespace *pidns)
{
#ifdef CONFIG_SYSCTL
	setup_sysctl_set(&pidns->set, &pid_table_root, set_is_seen);
	return pid_register_ns_sysctls_impl(pidns);
#else
	return 0;
#endif
}

void unregister_pidns_sysctls(struct pid_namespace *pidns)
{
#ifdef CONFIG_SYSCTL
	pid_unregister_ns_sysctls_impl(pidns);
#endif
}

void __init pid_idr_init(void)
{
	/* Verify no one has done anything silly: */
	BUILD_BUG_ON(PID_MAX_LIMIT >= PIDNS_ADDING);

	/* bump default and minimum pid_max based on number of cpus */
	init_pid_ns.pid_max = min(pid_max_max, max_t(int, init_pid_ns.pid_max,
				  PIDS_PER_CPU_DEFAULT * num_possible_cpus()));
	pid_max_min = max_t(int, pid_max_min,
				PIDS_PER_CPU_MIN * num_possible_cpus());
	pr_info("pid_max: default: %u minimum: %u\n", init_pid_ns.pid_max, pid_max_min);

	idr_init(&init_pid_ns.idr);

	init_pid_ns.pid_cachep = kmem_cache_create("pid",
			struct_size_t(struct pid, numbers, 1),
			__alignof__(struct pid),
			SLAB_HWCACHE_ALIGN | SLAB_PANIC | SLAB_ACCOUNT,
			NULL);
}

static __init int pid_namespace_sysctl_init(void)
{
#ifdef CONFIG_SYSCTL
	/* "kernel" directory will have already been initialized. */
	pid_bug_on(register_pidns_sysctls(&init_pid_ns));
#endif
	return 0;
}
subsys_initcall(pid_namespace_sysctl_init);

__unsafe static inline struct file *_Static file_err(long err)
{
	return __unsafe_forge_single(struct file *, ERR_PTR(err));
}

static struct file *__pidfd_fget(struct task_struct *task, int fd)
{
	struct file *__single __safec_nullable file;
	int ret;

	__unsafe { ret = down_read_killable(&task->signal->exec_update_lock); }
	if (ret)
		return file_err(ret);

	if (!ptrace_may_access(task, PTRACE_MODE_ATTACH_REALCREDS))
		file = file_err(-EPERM);
	else if (task->flags & PF_EXITING)
		file = file_err(-ESRCH);
	else
		file = fget_task(task, fd);

	__unsafe { up_read(&task->signal->exec_update_lock); }

	if (!file)
		return file_err((task->flags & PF_EXITING) ? -ESRCH : -EBADF);

	return file;
}

__unsafe static int pidfd_getfd(struct pid *pid, int fd)
{
	struct task_struct *task;
	struct file *file;
	int ret;

	task = get_pid_task(pid, PIDTYPE_PID);
	if (!task)
		return -ESRCH;

	file = __pidfd_fget(task, fd);
	put_task_struct(task);
	if (IS_ERR(file))
		return PTR_ERR(file);

	ret = receive_fd(file, NULL, O_CLOEXEC);
	fput(file);

	return ret;
}

__unsafe static __always_inline int pid_do_pidfd_getfd(int pidfd, int fd,
						       unsigned int flags)
{
	struct pid *pid;

	/* flags is currently unused - make sure it's unset */
	if (flags)
		return -EINVAL;

	CLASS(fd, f)(pidfd);
	if (fd_empty(f))
		return -EBADF;

	pid = pidfd_pid(fd_file(f));
	if (IS_ERR(pid))
		return PTR_ERR(pid);

	return pidfd_getfd(pid, fd);
}

/**
 * sys_pidfd_getfd() - Get a file descriptor from another process
 *
 * @pidfd:	the pidfd file descriptor of the process
 * @fd:		the file descriptor number to get
 * @flags:	flags on how to get the fd (reserved)
 *
 * This syscall gets a copy of a file descriptor from another process
 * based on the pidfd, and file descriptor number. It requires that
 * the calling process has the ability to ptrace the process represented
 * by the pidfd. The process which is having its file descriptor copied
 * is otherwise unaffected.
 *
 * Return: On success, a cloexec file descriptor is returned.
 *         On error, a negative errno number will be returned.
 */
SYSCALL_DEFINE3(pidfd_getfd, int, pidfd, int, fd,
		unsigned int, flags)
{
	return pid_do_pidfd_getfd(pidfd, fd, flags);
}

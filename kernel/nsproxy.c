// SPDX-License-Identifier: GPL-2.0-only
/*
 *  Copyright (C) 2006 IBM Corporation
 *
 *  Author: Serge Hallyn <serue@us.ibm.com>
 *
 *  Jun 2006 - namespaces support
 *             OpenVZ, SWsoft Inc.
 *             Pavel Emelianov <xemul@openvz.org>
 */

#include <linux/slab.h>
#include <linux/export.h>
#include <linux/nsproxy.h>
#include <linux/ns/ns_common_types.h>
#include <linux/init_task.h>
#include <linux/mnt_namespace.h>
#include <linux/utsname.h>
#include <linux/pid_namespace.h>
#include <net/net_namespace.h>
#include <linux/ipc_namespace.h>
#include <linux/time_namespace.h>
#include <linux/fs_struct.h>
#include <linux/proc_fs.h>
#include <linux/proc_ns.h>
#include <linux/file.h>
#include <linux/syscalls.h>
#include <linux/cgroup.h>
#include <linux/perf_event.h>
#include <linux/nstree.h>

#ifdef __SAFE_C__
struct __nsproxy_cache_box {
	struct kmem_cache *_Unchecked __safec_nullable ptr;
};

__unsafe static struct __nsproxy_cache_box __nsproxy_cachep_box;

__unsafe static __always_inline void
__nsproxy_cachep_set(struct kmem_cache *__safec_nullable s)
{
	__nsproxy_cachep_box.ptr = __unsafe_forge_single(
		struct kmem_cache *_Unchecked __safec_nullable, s);
}

__unsafe static __always_inline struct kmem_cache *_Static __safec_nullable
__nsproxy_cachep_get(void)
{
	return __unsafe_forge_single(struct kmem_cache *__safec_nullable,
				     __nsproxy_cachep_box.ptr);
}

__unsafe static __always_inline struct nsproxy *__safec_nullable
__safec_kmem_cache_alloc_nsproxy(struct kmem_cache *s, gfp_t flags)
{
	return kmem_cache_alloc(s, flags);
}

__unsafe static __always_inline void __safec_kmem_cache_free_nsproxy(
	struct kmem_cache *s, struct nsproxy *p)
{
	kmem_cache_free(s, p);
}

__unsafe static __always_inline void __nsproxy_cachep_init(void)
{
	__nsproxy_cachep_set(KMEM_CACHE(nsproxy, SLAB_PANIC|SLAB_ACCOUNT));
}

__unsafe static __always_inline struct nsproxy *__safec_err_nsproxy(
	struct task_struct *ctx, long err)
{
	(void)ctx;
	return ERR_PTR(err);
}

__unsafe static __always_inline struct ns_common *__safec_get_proc_ns(struct inode *inode)
{
	return get_proc_ns(inode);
}
#else
static struct kmem_cache *nsproxy_cachep;
#define __nsproxy_cachep_set(s) (nsproxy_cachep = (s))
#define __nsproxy_cachep_get() (nsproxy_cachep)
#define __nsproxy_cachep_init() \
	__nsproxy_cachep_set(KMEM_CACHE(nsproxy, SLAB_PANIC|SLAB_ACCOUNT))
#define __safec_kmem_cache_alloc_nsproxy(s, flags) kmem_cache_alloc(s, flags)
#define __safec_kmem_cache_free_nsproxy(s, p) kmem_cache_free(s, p)
#define __safec_err_nsproxy(ctx, err) ERR_PTR(err)
#define __safec_get_proc_ns(inode) get_proc_ns(inode)
#endif

__unsafe static __always_inline void nsp_put_all_ns(struct nsproxy *ns)
{
	put_mnt_ns(ns->mnt_ns);
	put_uts_ns(ns->uts_ns);
	put_ipc_ns(ns->ipc_ns);
	put_pid_ns(ns->pid_ns_for_children);
	put_time_ns(ns->time_ns);
	put_time_ns(ns->time_ns_for_children);
	put_cgroup_ns(ns->cgroup_ns);
	put_net(ns->net_ns);
}

__unsafe static __always_inline struct user_namespace *
nsp_task_user_ns(const struct task_struct *tsk)
{
	return task_cred_xxx((struct task_struct *)tsk, user_ns);
}

__unsafe static __always_inline struct user_namespace *
nsp_unshare_user_ns(struct cred *__safec_nullable new_cred)
{
	return new_cred ? new_cred->user_ns : current_user_ns();
}

static __always_inline struct nsproxy *__safec_nullable
nsp_swap_task_nsproxy(struct task_struct *p, struct nsproxy *__safec_nullable new)
{
	struct nsproxy *ns;

	task_lock(p);
	__unsafe {
		ns = p->nsproxy;
		p->nsproxy = new;
	}
	task_unlock(p);
	return ns;
}

__unsafe static __always_inline void nsp_get_nsproxy(struct nsproxy *ns)
{
	get_nsproxy(ns);
}

__unsafe static __always_inline void nsp_put_nsproxy(struct nsproxy *ns)
{
	put_nsproxy(ns);
}

__unsafe static __always_inline void nsp_release_nsset_fields(struct nsset *nsset)
{
	unsigned flags = nsset->flags;

	if (nsset->fs && (flags & CLONE_NEWNS) && (flags & ~CLONE_NEWNS))
		free_fs_struct(nsset->fs);
	if (nsset->nsproxy)
		nsproxy_free(nsset->nsproxy);
}

__unsafe static __always_inline int
nsp_ns_install(struct nsset *nsset, struct ns_common *ns)
{
	return ns->ops->install(nsset, ns);
}

__unsafe static __always_inline bool
nsp_same_time_ns(const struct nsproxy *ns)
{
	return likely(ns->time_ns_for_children == ns->time_ns);
}

__unsafe static __always_inline struct ns_common *
nsp_from_mnt_ns(struct nsproxy *nsp)
{
	return from_mnt_ns(nsp->mnt_ns);
}

__unsafe static __always_inline void
nsp_switch_cred_ns(const struct cred *old, const struct cred *new)
{
	ns_ref_active_get(new->user_ns);
	ns_ref_active_put(old->user_ns);
}

__unsafe static __always_inline void nsp_get_cred_ns(const struct task_struct *tsk)
{
	ns_ref_active_get(tsk->real_cred->user_ns);
}

__unsafe static __always_inline void nsp_exit_cred_ns(const struct task_struct *tsk)
{
	ns_ref_active_put(tsk->real_cred->user_ns);
}

__unsafe static __always_inline void nsp_put_nsset_cred(struct nsset *nsset)
{
	put_cred(nsset_cred(nsset));
}

__unsafe struct nsproxy init_nsproxy = {
	.count			= REFCOUNT_INIT(1),
	.uts_ns			= &init_uts_ns,
#if defined(CONFIG_POSIX_MQUEUE) || defined(CONFIG_SYSVIPC)
	.ipc_ns			= &init_ipc_ns,
#endif
	.mnt_ns			= NULL,
	.pid_ns_for_children	= &init_pid_ns,
#ifdef CONFIG_NET
	.net_ns			= &init_net,
#endif
#ifdef CONFIG_CGROUPS
	.cgroup_ns		= &init_cgroup_ns,
#endif
#ifdef CONFIG_TIME_NS
	.time_ns		= &init_time_ns,
	.time_ns_for_children	= &init_time_ns,
#endif
};

static inline struct nsproxy *create_nsproxy(struct task_struct *ctx)
{
	struct kmem_cache *__safec_nullable cachep = __nsproxy_cachep_get();
	struct nsproxy *__safec_nullable __single nsproxy;

	if (unlikely(!cachep))
		return __safec_err_nsproxy(ctx, -ENOMEM);
	nsproxy = __safec_kmem_cache_alloc_nsproxy(cachep, GFP_KERNEL);
	if (nsproxy) {
		refcount_set(&nsproxy->count, 1);
		return nsproxy;
	}
	return __safec_err_nsproxy(ctx, -ENOMEM);
}

void nsproxy_free(struct nsproxy *ns)
{
	struct kmem_cache *__safec_nullable cachep = __nsproxy_cachep_get();

	nsp_put_all_ns(ns);
	if (likely(cachep))
		__safec_kmem_cache_free_nsproxy(cachep, ns);
}

void deactivate_nsproxy(struct nsproxy *ns)
{
	nsproxy_ns_active_put(ns);
	nsproxy_free(ns);
}

__unsafe static struct nsproxy *nsp_create_new_namespaces(u64 flags,
	struct task_struct *tsk, struct user_namespace *user_ns,
	struct fs_struct *new_fs)
{
	struct nsproxy *new_nsp;
	int err;

	new_nsp = create_nsproxy(tsk);
	if (IS_ERR(new_nsp))
		return new_nsp;

	new_nsp->mnt_ns = copy_mnt_ns(flags, tsk->nsproxy->mnt_ns,
				      user_ns, new_fs);
	if (IS_ERR(new_nsp->mnt_ns)) {
		err = PTR_ERR(new_nsp->mnt_ns);
		goto out_ns;
	}

	new_nsp->uts_ns = copy_utsname(flags, user_ns, tsk->nsproxy->uts_ns);
	if (IS_ERR(new_nsp->uts_ns)) {
		err = PTR_ERR(new_nsp->uts_ns);
		goto out_uts;
	}

	new_nsp->ipc_ns = copy_ipcs(flags, user_ns, tsk->nsproxy->ipc_ns);
	if (IS_ERR(new_nsp->ipc_ns)) {
		err = PTR_ERR(new_nsp->ipc_ns);
		goto out_ipc;
	}

	new_nsp->pid_ns_for_children =
		copy_pid_ns(flags, user_ns, tsk->nsproxy->pid_ns_for_children);
	if (IS_ERR(new_nsp->pid_ns_for_children)) {
		err = PTR_ERR(new_nsp->pid_ns_for_children);
		goto out_pid;
	}

	new_nsp->cgroup_ns = copy_cgroup_ns(flags, user_ns,
					    tsk->nsproxy->cgroup_ns);
	if (IS_ERR(new_nsp->cgroup_ns)) {
		err = PTR_ERR(new_nsp->cgroup_ns);
		goto out_cgroup;
	}

	new_nsp->net_ns = copy_net_ns(flags, user_ns, tsk->nsproxy->net_ns);
	if (IS_ERR(new_nsp->net_ns)) {
		err = PTR_ERR(new_nsp->net_ns);
		goto out_net;
	}

	new_nsp->time_ns_for_children = copy_time_ns(flags, user_ns,
					tsk->nsproxy->time_ns_for_children);
	if (IS_ERR(new_nsp->time_ns_for_children)) {
		err = PTR_ERR(new_nsp->time_ns_for_children);
		goto out_time;
	}
#if defined(__SAFE_C__) && defined(CONFIG_TIME_NS)
	new_nsp->time_ns = __unsafe_forge_single(struct time_namespace *,
		(unsigned long)get_time_ns(tsk->nsproxy->time_ns));
__unsafe static __always_inline void
nsp_timens_on_fork(struct nsproxy *ns, struct task_struct *tsk)
{
	timens_on_fork(ns, tsk);
}
#else
	new_nsp->time_ns = get_time_ns(tsk->nsproxy->time_ns);
#endif

	return new_nsp;

out_time:
	put_net(new_nsp->net_ns);
out_net:
	put_cgroup_ns(new_nsp->cgroup_ns);
out_cgroup:
	put_pid_ns(new_nsp->pid_ns_for_children);
out_pid:
	put_ipc_ns(new_nsp->ipc_ns);
out_ipc:
	put_uts_ns(new_nsp->uts_ns);
out_uts:
	put_mnt_ns(new_nsp->mnt_ns);
out_ns:
	{
		struct kmem_cache *__safec_nullable cachep = __nsproxy_cachep_get();

		if (likely(cachep))
			__safec_kmem_cache_free_nsproxy(cachep, new_nsp);
	}
	return __safec_err_nsproxy(tsk, err);
}

/*
 * Create new nsproxy and all of its the associated namespaces.
 * Return the newly created nsproxy.  Do not attach this to the task,
 * leave it to the caller to do proper locking and attach it to task.
 */
static struct nsproxy *create_new_namespaces(u64 flags,
	struct task_struct *tsk, struct user_namespace *user_ns,
	struct fs_struct *new_fs)
{
	return nsp_create_new_namespaces(flags, tsk, user_ns, new_fs);
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
nsp_copy_task_namespaces(u64 flags, struct task_struct *tsk)
{
	struct user_namespace *user_ns = task_cred_xxx(tsk, user_ns);
	struct nsproxy *new_ns;

	new_ns = create_new_namespaces(flags, tsk, user_ns, tsk->fs);
	if (IS_ERR(new_ns))
		return PTR_ERR(new_ns);

	if ((flags & CLONE_VM) == 0)
		timens_on_fork(new_ns, tsk);

	nsproxy_ns_active_get(new_ns);
	tsk->nsproxy = new_ns;
	return 0;
}
#endif

/*
 * called from clone.  This now handles copy for nsproxy and all
 * namespaces therein.
 */
int copy_namespaces(u64 flags, struct task_struct *tsk)
{
	struct nsproxy *old_ns;
	struct user_namespace *user_ns = nsp_task_user_ns(tsk);
#ifndef __SAFE_C__
	struct nsproxy *new_ns;
#endif

	__unsafe { old_ns = tsk->nsproxy; }

	if (likely(!(flags & (CLONE_NS_ALL & ~CLONE_NEWUSER)))) {
		if ((flags & CLONE_VM) || nsp_same_time_ns(old_ns)) {
			nsp_get_nsproxy(old_ns);
			return 0;
		}
	} else if (!ns_capable(user_ns, CAP_SYS_ADMIN))
		return -EPERM;

	/*
	 * CLONE_NEWIPC must detach from the undolist: after switching
	 * to a new ipc namespace, the semaphore arrays from the old
	 * namespace are unreachable.  In clone parlance, CLONE_SYSVSEM
	 * means share undolist with parent, so we must forbid using
	 * it along with CLONE_NEWIPC.
	 */
	if ((flags & (CLONE_NEWIPC | CLONE_SYSVSEM)) ==
		(CLONE_NEWIPC | CLONE_SYSVSEM))
		return -EINVAL;

#ifdef __SAFE_C__
	return nsp_copy_task_namespaces(flags, tsk);
#else
	new_ns = create_new_namespaces(flags, tsk, user_ns, tsk->fs);
	if (IS_ERR(new_ns))
		return  PTR_ERR(new_ns);

	if ((flags & CLONE_VM) == 0)
		timens_on_fork(new_ns, tsk);

	nsproxy_ns_active_get(new_ns);
	tsk->nsproxy = new_ns;
	return 0;
#endif
}

__unsafe static __always_inline int nsp_unshare_create(
	u64 flags,
	struct nsproxy *_Unchecked __safec_nullable *new_nsp,
	struct user_namespace *user_ns,
	struct fs_struct *__safec_nullable new_fs)
{
	struct nsproxy *nsp;

	nsp = create_new_namespaces(flags, current, user_ns,
				    new_fs ? new_fs : current->fs);
	*new_nsp = __unsafe_forge_single(struct nsproxy *_Unchecked __safec_nullable, nsp);
	if (IS_ERR(nsp))
		return PTR_ERR(nsp);
	return 0;
}

/*
 * Called from unshare. Unshare all the namespaces part of nsproxy.
 * On success, returns the new nsproxy.
 */
int unshare_nsproxy_namespaces(unsigned long unshare_flags,
	struct nsproxy *_Unchecked __safec_nullable *new_nsp,
	struct cred *__safec_nullable new_cred,
	struct fs_struct *__safec_nullable new_fs)
{
	struct user_namespace *user_ns;
	u64 flags = unshare_flags;

	if (!(flags & (CLONE_NS_ALL & ~CLONE_NEWUSER)))
		return 0;

	user_ns = nsp_unshare_user_ns(new_cred);
	if (!ns_capable(user_ns, CAP_SYS_ADMIN))
		return -EPERM;

	/*
	 * Convert the 32-bit UNSHARE_EMPTY_MNTNS (which aliases
	 * CLONE_PARENT_SETTID) to the unique 64-bit CLONE_EMPTY_MNTNS.
	 */
	if (flags & UNSHARE_EMPTY_MNTNS) {
		flags &= ~(u64)UNSHARE_EMPTY_MNTNS;
		flags |= CLONE_EMPTY_MNTNS;
	}

	return nsp_unshare_create(flags, new_nsp, user_ns, new_fs);
}

void switch_task_namespaces(struct task_struct *p, struct nsproxy *new)
{
	struct nsproxy *ns;

	might_sleep();

	if (new)
		nsproxy_ns_active_get(new);

	ns = nsp_swap_task_nsproxy(p, new);

	if (ns)
		nsp_put_nsproxy(ns);
}

void exit_nsproxy_namespaces(struct task_struct *p)
{
	switch_task_namespaces(p, NULL);
}

void switch_cred_namespaces(const struct cred *old, const struct cred *new)
{
	nsp_switch_cred_ns(old, new);
}

void get_cred_namespaces(struct task_struct *tsk)
{
	nsp_get_cred_ns(tsk);
}

void exit_cred_namespaces(struct task_struct *tsk)
{
	nsp_exit_cred_ns(tsk);
}

__unsafe static __always_inline int nsp_do_exec_namespaces(void)
{
	struct task_struct *tsk = current;
	struct nsproxy *new;

	if (tsk->nsproxy->time_ns_for_children == tsk->nsproxy->time_ns)
		return 0;

	new = create_new_namespaces(0, tsk, current_user_ns(), tsk->fs);
	if (IS_ERR(new))
		return PTR_ERR(new);

	timens_on_fork(new, tsk);
	switch_task_namespaces(tsk, new);
	return 0;
}

int exec_task_namespaces(void)
{
	return nsp_do_exec_namespaces();
}

static int check_setns_flags(unsigned long flags)
{
	if (!flags || (flags & ~CLONE_NS_ALL))
		return -EINVAL;

#ifndef CONFIG_USER_NS
	if (flags & CLONE_NEWUSER)
		return -EINVAL;
#endif
#ifndef CONFIG_PID_NS
	if (flags & CLONE_NEWPID)
		return -EINVAL;
#endif
#ifndef CONFIG_UTS_NS
	if (flags & CLONE_NEWUTS)
		return -EINVAL;
#endif
#ifndef CONFIG_IPC_NS
	if (flags & CLONE_NEWIPC)
		return -EINVAL;
#endif
#ifndef CONFIG_CGROUPS
	if (flags & CLONE_NEWCGROUP)
		return -EINVAL;
#endif
#ifndef CONFIG_NET_NS
	if (flags & CLONE_NEWNET)
		return -EINVAL;
#endif
#ifndef CONFIG_TIME_NS
	if (flags & CLONE_NEWTIME)
		return -EINVAL;
#endif

	return 0;
}

static void put_nsset(struct nsset *nsset)
{
	unsigned flags = nsset->flags;

	if (flags & CLONE_NEWUSER)
		nsp_put_nsset_cred(nsset);
	/*
	 * We only created a temporary copy if we attached to more than just
	 * the mount namespace.
	 */
	nsp_release_nsset_fields(nsset);
}

__unsafe static int nsp_prepare_nsset(unsigned flags, struct nsset *nsset)
{
	struct task_struct *me = current;

	nsset->flags = flags;
	nsset->nsproxy = create_new_namespaces(0, me, current_user_ns(), me->fs);
	if (IS_ERR(nsset->nsproxy))
		return PTR_ERR(nsset->nsproxy);

	if (flags & CLONE_NEWUSER) {
#ifdef __SAFE_C__
		struct cred *__safec_nullable cred = prepare_creds();

		if (!cred)
			goto out;
		nsset->cred = cred;
#else
		nsset->cred = prepare_creds();
#endif
	} else {
		nsset->cred = current_cred();
	}
	if (!nsset->cred)
		goto out;

	/* Only create a temporary copy of fs_struct if we really need to. */
	if (flags == CLONE_NEWNS) {
		nsset->fs = me->fs;
	} else if (flags & CLONE_NEWNS) {
		nsset->fs = copy_fs_struct(me->fs);
		if (!nsset->fs)
			goto out;
	}

	return 0;

out:
	put_nsset(nsset);
	return -ENOMEM;
}

static int prepare_nsset(unsigned flags, struct nsset *nsset)
{
	return nsp_prepare_nsset(flags, nsset);
}

static inline int validate_ns(struct nsset *nsset, struct ns_common *ns)
{
	int ret;

	ret = security_namespace_install(nsset, ns);
	if (ret)
		return ret;

	return nsp_ns_install(nsset, ns);
}

/*
 * This is the inverse operation to unshare().
 * Ordering is equivalent to the standard ordering used everywhere else
 * during unshare and process creation. The switch to the new set of
 * namespaces occurs at the point of no return after installation of
 * all requested namespaces was successful in commit_nsset().
 */
static int validate_nsset(struct nsset *nsset, struct pid *pid)
{
	int ret = 0;
	unsigned flags = nsset->flags;
#ifdef __SAFE_C__
	struct user_namespace *__safec_nullable user_ns = 0;
#else
	struct user_namespace *user_ns = NULL;
#endif
	struct pid_namespace *pid_ns = NULL;
	struct nsproxy *nsp;
	struct task_struct *tsk;

	/* Take a "snapshot" of the target task's namespaces. */
	rcu_read_lock();
	tsk = pid_task(pid, PIDTYPE_PID);
	if (!tsk) {
		rcu_read_unlock();
		return -ESRCH;
	}

	if (!ptrace_may_access(tsk, PTRACE_MODE_READ_REALCREDS)) {
		rcu_read_unlock();
		return -EPERM;
	}

	task_lock(tsk);
	__unsafe { nsp = tsk->nsproxy; }
	if (nsp)
		nsp_get_nsproxy(nsp);
	task_unlock(tsk);
	if (!nsp) {
		rcu_read_unlock();
		return -ESRCH;
	}

#ifdef CONFIG_PID_NS
	if (flags & CLONE_NEWPID) {
		pid_ns = task_active_pid_ns(tsk);
		if (unlikely(!pid_ns)) {
			rcu_read_unlock();
			ret = -ESRCH;
			goto out;
		}
		get_pid_ns(pid_ns);
	}
#endif

#ifdef CONFIG_USER_NS
	if (flags & CLONE_NEWUSER)
		user_ns = get_user_ns(__task_cred(tsk)->user_ns);
#endif
	rcu_read_unlock();

	/*
	 * Install requested namespaces. The caller will have
	 * verified earlier that the requested namespaces are
	 * supported on this kernel. We don't report errors here
	 * if a namespace is requested that isn't supported.
	 */
#ifdef CONFIG_USER_NS
	if (flags & CLONE_NEWUSER) {
		if (!user_ns) {
			ret = -ESRCH;
			goto out;
		}
		ret = validate_ns(nsset, &user_ns->ns);
		if (ret)
			goto out;
	}
#endif

	if (flags & CLONE_NEWNS) {
		ret = validate_ns(nsset, nsp_from_mnt_ns(nsp));
		if (ret)
			goto out;
	}

#ifdef CONFIG_UTS_NS
	if (flags & CLONE_NEWUTS) {
		ret = validate_ns(nsset, &nsp->uts_ns->ns);
		if (ret)
			goto out;
	}
#endif

#ifdef CONFIG_IPC_NS
	if (flags & CLONE_NEWIPC) {
		ret = validate_ns(nsset, &nsp->ipc_ns->ns);
		if (ret)
			goto out;
	}
#endif

#ifdef CONFIG_PID_NS
	if (flags & CLONE_NEWPID) {
		ret = validate_ns(nsset, &pid_ns->ns);
		if (ret)
			goto out;
	}
#endif

#ifdef CONFIG_CGROUPS
	if (flags & CLONE_NEWCGROUP) {
		ret = validate_ns(nsset, &nsp->cgroup_ns->ns);
		if (ret)
			goto out;
	}
#endif

#ifdef CONFIG_NET_NS
	if (flags & CLONE_NEWNET) {
		ret = validate_ns(nsset, &nsp->net_ns->ns);
		if (ret)
			goto out;
	}
#endif

#ifdef CONFIG_TIME_NS
	if (flags & CLONE_NEWTIME) {
		ret = validate_ns(nsset, &nsp->time_ns->ns);
		if (ret)
			goto out;
	}
#endif

out:
	if (pid_ns)
		put_pid_ns(pid_ns);
	if (nsp)
		nsp_put_nsproxy(nsp);
	if (user_ns)
		put_user_ns(user_ns);

	return ret;
}

/*
 * This is the point of no return. There are just a few namespaces
 * that do some actual work here and it's sufficiently minimal that
 * a separate ns_common operation seems unnecessary for now.
 * Unshare is doing the same thing. If we'll end up needing to do
 * more in a given namespace or a helper here is ultimately not
 * exported anymore a simple commit handler for each namespace
 * should be added to ns_common.
 */
__unsafe static void nsp_commit_nsset(struct nsset *nsset)
{
	unsigned flags = nsset->flags;
	struct task_struct *me = current;

#ifdef CONFIG_USER_NS
	if (flags & CLONE_NEWUSER) {
		/* transfer ownership */
		commit_creds(nsset_cred(nsset));
		nsset->cred = NULL;
	}
#endif

	/* We only need to commit if we have used a temporary fs_struct. */
	if ((flags & CLONE_NEWNS) && (flags & ~CLONE_NEWNS)) {
		set_fs_root(me->fs, &nsset->fs->root);
		set_fs_pwd(me->fs, &nsset->fs->pwd);
	}

#ifdef CONFIG_IPC_NS
	if (flags & CLONE_NEWIPC)
		exit_sem(me);
#endif

#ifdef CONFIG_TIME_NS
	if (flags & CLONE_NEWTIME)
		timens_commit(me, nsset->nsproxy->time_ns);
#endif

	/* transfer ownership */
	switch_task_namespaces(me, nsset->nsproxy);
	nsset->nsproxy = NULL;
}

static void commit_nsset(struct nsset *nsset)
{
	nsp_commit_nsset(nsset);
}

__unsafe static int nsp_do_setns(struct fd f, int flags)
{
#ifdef __SAFE_C__
	struct ns_common *__safec_nullable ns = 0;
#else
	struct ns_common *ns = NULL;
#endif
	struct nsset nsset = {};
	int err = 0;

	if (proc_ns_file(fd_file(f))) {
		ns = __safec_get_proc_ns(file_inode(fd_file(f)));
		if (!ns) {
			err = -EINVAL;
			goto out;
		}
		if (flags && (ns->ns_type != flags))
			err = -EINVAL;
		flags = ns->ns_type;
	} else if (!IS_ERR(pidfd_pid(fd_file(f)))) {
		err = check_setns_flags(flags);
	} else {
		err = -EINVAL;
	}
	if (err)
		goto out;

	err = prepare_nsset(flags, &nsset);
	if (err)
		goto out;

	if (proc_ns_file(fd_file(f))) {
		if (!ns) {
			err = -EINVAL;
			goto out;
		}
		err = validate_ns(&nsset, ns);
	} else
		err = validate_nsset(&nsset, pidfd_pid(fd_file(f)));
	if (!err) {
		commit_nsset(&nsset);
		perf_event_namespaces(current);
	}
	put_nsset(&nsset);
out:
	return err;
}

SYSCALL_DEFINE2(setns, int, fd, int, flags)
{
	struct fd f = fdget(fd);
	int err;

	if (fd_empty(f))
		return -EBADF;

	err = nsp_do_setns(f, flags);
	fdput(f);
	return err;
}

int __init nsproxy_cache_init(void)
{
	__nsproxy_cachep_init();
	return 0;
}

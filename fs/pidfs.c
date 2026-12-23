// SPDX-License-Identifier: GPL-2.0
#include <linux/anon_inodes.h>
#include <linux/compat.h>
#include <linux/exportfs.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/cgroup.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/pid.h>
#include <linux/pidfs.h>
#include <linux/sched/signal.h>
#include <linux/signal.h>
#include <linux/pid_namespace.h>
#include <linux/poll.h>
#include <linux/proc_fs.h>
#include <linux/proc_ns.h>
#include <linux/pseudo_fs.h>
#include <linux/ptrace.h>
#include <linux/seq_file.h>
#include <uapi/linux/pidfd.h>
#include <linux/ipc_namespace.h>
#include <linux/time_namespace.h>
#include <linux/utsname.h>
#include <net/net_namespace.h>
#include <linux/coredump.h>
#include <linux/rhashtable.h>
#include <linux/llist.h>
#include <linux/xattr.h>
#include <linux/cookie.h>

#include "internal.h"
#include "mount.h"

#define PIDFS_PID_DEAD ERR_PTR(-ESRCH)

__unsafe static struct kmem_cache *__safec_nullable pidfs_attr_cachep __ro_after_init;

__unsafe static struct path pidfs_root_path = {};

__unsafe static struct simple_xattr_cache pidfs_xa_cache;

__unsafe static __always_inline struct pidfs_attr *__safec_nullable
pidfs_pid_attr(const struct pid *pid)
{
	return pid->attr;
}

__unsafe static __always_inline struct pidfs_attr *__safec_nullable
pidfs_read_attr(const struct pid *pid)
{
	return READ_ONCE(pid->attr);
}

__unsafe static __always_inline struct dentry *
pidfs_dentry_err(long err)
{
	return __unsafe_forge_single(struct dentry *, ERR_PTR(err));
}

__unsafe static __always_inline struct dentry *__safec_nullable
pidfs_dentry_null(void)
{
	return 0;
}

__unsafe static __always_inline struct file *
pidfs_file_err(long err)
{
	return __unsafe_forge_single(struct file *, ERR_PTR(err));
}

__unsafe static __always_inline struct pid *
pidfs_pid_err(long err)
{
	return __unsafe_forge_single(struct pid *, ERR_PTR(err));
}

__unsafe static __always_inline struct pidfs_attr *__safec_nullable __single
pidfs_alloc_attr(gfp_t gfp)
{
	return kmem_cache_zalloc(pidfs_attr_cachep, gfp);
}

__unsafe static __always_inline void
pidfs_set_attr_dead(struct pid *pid)
{
	pid->attr = PIDFS_PID_DEAD;
}

__unsafe static __always_inline void
pidfs_set_attr(struct pid *pid, struct pidfs_attr *__single attr)
{
	pid->attr = attr;
}

__unsafe static __always_inline void
pidfs_get_root_impl(struct path *path)
{
	*path = pidfs_root_path;
	path_get(path);
}

void pidfs_get_root(struct path *path)
{
	pidfs_get_root_impl(path);
}

enum pidfs_attr_mask_bits {
	PIDFS_ATTR_BIT_EXIT	= 0,
	PIDFS_ATTR_BIT_COREDUMP	= 1,
};

struct pidfs_anon_attr {
	unsigned long attr_mask;
	struct /* exit info */ {
		__u64 cgroupid;
		__s32 exit_code;
	};
	__u32 coredump_mask;
	__u32 coredump_signal;
	__u32 coredump_code;
};

__unsafe static struct rhashtable pidfs_ino_ht;

static const struct rhashtable_params pidfs_ino_ht_params = {
	.key_offset		= offsetof(struct pid, ino),
	.key_len		= sizeof(u64),
	.head_offset		= offsetof(struct pid, pidfs_hash),
	.automatic_shrinking	= true,
};

/*
 * inode number handling
 *
 * On 64 bit nothing special happens. The 64bit number assigned
 * to struct pid is the inode number.
 *
 * On 32 bit the 64 bit number assigned to struct pid is split
 * into two 32 bit numbers. The lower 32 bits are used as the
 * inode number and the upper 32 bits are used as the inode
 * generation number.
 *
 * On 32 bit pidfs_ino() will return the lower 32 bit. When
 * pidfs_ino() returns zero a wrap around happened. When a
 * wraparound happens the 64 bit number will be incremented by 1
 * so inode numbering starts at 1 again.
 *
 * On 64 bit comparing two pidfds is as simple as comparing
 * inode numbers.
 *
 * When a wraparound happens on 32 bit multiple pidfds with the
 * same inode number are likely to exist (This isn't a problem
 * since before pidfs pidfds used the anonymous inode meaning
 * all pidfds had the same inode number.). Userspace can
 * reconstruct the 64 bit identifier by retrieving both the
 * inode number and the inode generation number to compare or
 * use file handles.
 */
struct pidfs_attr {
	struct list_head xattrs;
#ifndef __SAFE_C__
	union {
#endif
		struct pidfs_anon_attr;
		struct llist_node pidfs_llist;
#ifndef __SAFE_C__
	};
#endif
};

#if BITS_PER_LONG == 32

static DEFINE_SPINLOCK(pidfs_ino_lock);
static u64 pidfs_ino_nr = 1;

static inline unsigned long pidfs_ino(u64 ino)
{
	return lower_32_bits(ino);
}

/* On 32 bit the generation number are the upper 32 bits. */
static inline u32 pidfs_gen(u64 ino)
{
	return upper_32_bits(ino);
}

static inline u64 pidfs_alloc_ino(void)
{
	u64 ino;

	spin_lock(&pidfs_ino_lock);
	if (pidfs_ino(pidfs_ino_nr) == 0)
		pidfs_ino_nr++;
	ino = pidfs_ino_nr++;
	spin_unlock(&pidfs_ino_lock);
	return ino;
}

#else

/* On 64 bit simply return ino. */
static inline unsigned long pidfs_ino(u64 ino)
{
	return ino;
}

/* On 64 bit the generation number is 0. */
static inline u32 pidfs_gen(u64 ino)
{
	return 0;
}

static DEFINE_PER_CPU(struct pcpu_gen_cookie, __pidfs_ino_cookie);
__unsafe static struct gen_cookie pidfs_ino_cookie = {
	.local		= &__pidfs_ino_cookie,
	.forward_last	= ATOMIC64_INIT(0),
	.reverse_last	= ATOMIC64_INIT(0),
};

__unsafe static __always_inline u64 pidfs_alloc_ino(void)
{
	u64 ino;

	preempt_disable();
	ino = gen_cookie_next(&pidfs_ino_cookie);
	preempt_enable();

	VFS_WARN_ON_ONCE(ino < 1);
	return ino;
}

#endif

void pidfs_prepare_pid(struct pid *pid)
{
#ifdef __SAFE_C__
	__unsafe {
		pid->stashed = 0;
		pid->attr = 0;
	}
#else
	pid->stashed = NULL;
	pid->attr = NULL;
#endif
	pid->ino = 0;
}

int pidfs_add_pid(struct pid *pid)
{
	int ret;

	pid->ino = pidfs_alloc_ino();
	ret = rhashtable_insert_fast(&pidfs_ino_ht, &pid->pidfs_hash,
				     pidfs_ino_ht_params);
	if (unlikely(ret))
		pid->ino = 0;
	return ret;
}

void pidfs_remove_pid(struct pid *pid)
{
	if (likely(pid->ino))
		rhashtable_remove_fast(&pidfs_ino_ht, &pid->pidfs_hash,
				       pidfs_ino_ht_params);
}

__unsafe static LLIST_HEAD(pidfs_free_list);

__unsafe static void pidfs_free_attr_work(struct work_struct *work)
{
	struct pidfs_attr *attr, *next;
	struct llist_node *head;

	head = llist_del_all(&pidfs_free_list);
	llist_for_each_entry_safe(attr, next, head, pidfs_llist) {
		simple_xattrs_free(&pidfs_xa_cache, &attr->xattrs, NULL);
		kfree(attr);
	}
}

__unsafe static DECLARE_WORK(pidfs_free_work, pidfs_free_attr_work);

__unsafe static __always_inline void pidfs_free_pid_impl(struct pid *pid)
{
	struct pidfs_attr *__safec_nullable attr = pid->attr;

	VFS_WARN_ON_ONCE(pid->stashed);
	if (unlikely(!attr))
		return;
	if (IS_ERR(attr))
		return;

	if (likely(list_empty(&attr->xattrs)))
		kfree(attr);
	else if (llist_add(&attr->pidfs_llist, &pidfs_free_list))
		schedule_work(&pidfs_free_work);
}

void pidfs_free_pid(struct pid *pid)
{
	pidfs_free_pid_impl(pid);
}

#ifdef CONFIG_PROC_FS
/**
 * pidfd_show_fdinfo - print information about a pidfd
 * @m: proc fdinfo file
 * @f: file referencing a pidfd
 *
 * Pid:
 * This function will print the pid that a given pidfd refers to in the
 * pid namespace of the procfs instance.
 * If the pid namespace of the process is not a descendant of the pid
 * namespace of the procfs instance 0 will be shown as its pid. This is
 * similar to calling getppid() on a process whose parent is outside of
 * its pid namespace.
 *
 * NSpid:
 * If pid namespaces are supported then this function will also print
 * the pid of a given pidfd refers to for all descendant pid namespaces
 * starting from the current pid namespace of the instance, i.e. the
 * Pid field and the first entry in the NSpid field will be identical.
 * If the pid namespace of the process is not a descendant of the pid
 * namespace of the procfs instance 0 will be shown as its first NSpid
 * entry and no others will be shown.
 * Note that this differs from the Pid and NSpid fields in
 * /proc/<pid>/status where Pid and NSpid are always shown relative to
 * the  pid namespace of the procfs instance. The difference becomes
 * obvious when sending around a pidfd between pid namespaces from a
 * different branch of the tree, i.e. where no ancestral relation is
 * present between the pid namespaces:
 * - create two new pid namespaces ns1 and ns2 in the initial pid
 *   namespace (also take care to create new mount namespaces in the
 *   new pid namespace and mount procfs)
 * - create a process with a pidfd in ns1
 * - send pidfd from ns1 to ns2
 * - read /proc/self/fdinfo/<pidfd> and observe that both Pid and NSpid
 *   have exactly one entry, which is 0
 */
__unsafe static void pidfd_show_fdinfo(struct seq_file *m, struct file *f)
{
	struct pid *pid = pidfd_pid(f);
	struct pid_namespace *ns;
	pid_t nr = -1;

	if (likely(pid_has_task(pid, PIDTYPE_PID))) {
		ns = proc_pid_ns(file_inode(m->file)->i_sb);
		nr = pid_nr_ns(pid, ns);
	}

	seq_put_decimal_ll(m, "Pid:\t", nr);

#ifdef CONFIG_PID_NS
	seq_put_decimal_ll(m, "\nNSpid:\t", nr);
	if (nr > 0) {
		int i;

		/* If nr is non-zero it means that 'pid' is valid and that
		 * ns, i.e. the pid namespace associated with the procfs
		 * instance, is in the pid namespace hierarchy of pid.
		 * Start at one below the already printed level.
		 */
#ifdef __SAFE_C__
		const struct upid *nums;

		__unsafe {
			nums = __unsafe_forge_bidi_indexable(const struct upid *,
				pid->numbers,
				(pid->level + 1) * sizeof(struct upid));
		}
		for (i = ns->level + 1; i <= pid->level; i++)
			seq_put_decimal_ll(m, "\t", nums[i].nr);
#else
		for (i = ns->level + 1; i <= pid->level; i++)
			seq_put_decimal_ll(m, "\t", pid->numbers[i].nr);
#endif
	}
#endif
	seq_putc(m, '\n');
}
#endif

/*
 * Poll support for process exit notification.
 */
__unsafe static __always_inline void
pidfs_poll_wait(struct file *file, struct poll_table_struct *pts)
{
	poll_wait(file, &pidfd_pid(file)->wait_pidfd, pts);
}

static __poll_t pidfd_poll(struct file *file, struct poll_table_struct *pts)
{
	struct pid *pid = pidfd_pid(file);
	struct task_struct *task;
	__poll_t poll_flags = 0;

	pidfs_poll_wait(file, pts);
	pid = pidfd_pid(file);
	/*
	 * Don't wake waiters if the thread-group leader exited
	 * prematurely. They either get notified when the last subthread
	 * exits or not at all if one of the remaining subthreads execs
	 * and assumes the struct pid of the old thread-group leader.
	 */
	rcu_read_lock();
	task = pid_task(pid, PIDTYPE_PID);
	if (!task)
		poll_flags = EPOLLIN | EPOLLRDNORM | EPOLLHUP;
	else if (task->exit_state && !delay_group_leader(task))
		poll_flags = EPOLLIN | EPOLLRDNORM;
	rcu_read_unlock();

	return poll_flags;
}

__unsafe static inline bool pid_in_current_pidns(const struct pid *pid)
{
	const struct pid_namespace *ns = task_active_pid_ns(current);

	if (ns->level <= pid->level) {
#ifdef __SAFE_C__
		const struct upid *nums =
			__unsafe_forge_bidi_indexable(const struct upid *,
				pid->numbers,
				(pid->level + 1) * sizeof(struct upid));
		return nums[ns->level].ns == ns;
#else
		return pid->numbers[ns->level].ns == ns;
#endif
	}

	return false;
}

static __u32 pidfs_coredump_mask(enum task_dumpable dumpable)
{
	switch (dumpable) {
	case TASK_DUMPABLE_OWNER:
		return PIDFD_COREDUMP_USER;
	case TASK_DUMPABLE_ROOT:
		return PIDFD_COREDUMP_ROOT;
	case TASK_DUMPABLE_OFF:
		return PIDFD_COREDUMP_SKIP;
	default:
		WARN_ON_ONCE(true);
	}

	return 0;
}

/* This must be updated whenever a new flag is added */
#define PIDFD_INFO_SUPPORTED (PIDFD_INFO_PID | \
			      PIDFD_INFO_CREDS | \
			      PIDFD_INFO_CGROUPID | \
			      PIDFD_INFO_EXIT | \
			      PIDFD_INFO_COREDUMP | \
			      PIDFD_INFO_SUPPORTED_MASK | \
			      PIDFD_INFO_COREDUMP_SIGNAL | \
			      PIDFD_INFO_COREDUMP_CODE)

static bool pidfs_task_owns_pid(struct task_struct *task, struct pid *pid)
{
	bool owns;

	rcu_read_lock();
	owns = pid_task(pid, PIDTYPE_PID) == task;
	rcu_read_unlock();
	return owns;
}

__unsafe static __always_inline struct pidfd_info __user *__safec_nullable __single
pidfs_uinfo_ptr(unsigned long arg)
{
	return __unsafe_forge_single(struct pidfd_info __user *, arg);
}

__unsafe static __always_inline __u32 __user *__single
pidfs_u32_user_ptr(unsigned long arg)
{
	return __unsafe_forge_single(__u32 __user *, arg);
}

__unsafe static long pidfd_info(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct pidfd_info __user *__safec_nullable __single uinfo = pidfs_uinfo_ptr(arg);
	struct task_struct *__safec_nullable task = NULL;
	struct pid *pid = pidfd_pid(file);
	size_t usize = _IOC_SIZE(cmd);
	struct pidfd_info kinfo = {};
	struct user_namespace *user_ns;
	struct pidfs_attr *__safec_nullable attr;
	const struct cred *c;
	__u64 mask;
	long ret;

	BUILD_BUG_ON(sizeof(struct pidfd_info) != PIDFD_INFO_SIZE_VER3);

	if (!uinfo)
		return -EINVAL;
	if (usize < PIDFD_INFO_SIZE_VER0)
		return -EINVAL; /* First version, no smaller struct possible */

	if (copy_from_user(&mask, &uinfo->mask, sizeof(mask)))
		return -EFAULT;

	/*
	 * Restrict information retrieval to tasks within the caller's pid
	 * namespace hierarchy.
	 */
	if (!pid_in_current_pidns(pid))
		return -EREMOTE;

	attr = pidfs_read_attr(pid);
	if (!attr || IS_ERR(attr))
		return -ESRCH;
again:
	/*
	 * Look for the task first. pidfs_exit() records the exit information
	 * before the task is unhashed, so if the task is gone the information
	 * is there.
	 */
	task = get_pid_task(pid, PIDTYPE_PID);
	if (!task)
		smp_rmb(); /* pairs with smp_mb__after_atomic() in pidfs_exit() */

	if (mask & PIDFD_INFO_EXIT) {
		if (test_bit(PIDFS_ATTR_BIT_EXIT, &attr->attr_mask)) {
			smp_rmb();
			kinfo.mask |= PIDFD_INFO_EXIT;
#ifdef CONFIG_CGROUPS
			kinfo.cgroupid = attr->cgroupid;
			kinfo.mask |= PIDFD_INFO_CGROUPID;
#endif
			kinfo.exit_code = attr->exit_code;
		}
	}

	if (mask & PIDFD_INFO_COREDUMP) {
		if (test_bit(PIDFS_ATTR_BIT_COREDUMP, &attr->attr_mask)) {
			smp_rmb();
			kinfo.mask |= PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL | PIDFD_INFO_COREDUMP_CODE;
			kinfo.coredump_mask = attr->coredump_mask;
			kinfo.coredump_signal = attr->coredump_signal;
			kinfo.coredump_code = attr->coredump_code;
		}
	}

	if (!task) {
		/*
		 * If the task has already been reaped, only exit
		 * information is available
		 */
		if (!(mask & PIDFD_INFO_EXIT))
			return -ESRCH;

		goto copy_out;
	}

	c = get_task_cred(task);
	if (!c) {
		ret = -ESRCH;
		goto out_put_task;
	}

	if ((mask & PIDFD_INFO_COREDUMP) && !kinfo.coredump_mask) {
		kinfo.coredump_mask = pidfs_coredump_mask(task_exec_state_get_dumpable(task));
		kinfo.mask |= PIDFD_INFO_COREDUMP;
		/* No coredump actually took place, so no coredump signal. */
	}

	/* Unconditionally return identifiers and credentials, the rest only on request */

	user_ns = current_user_ns();
	kinfo.ruid = from_kuid_munged(user_ns, c->uid);
	kinfo.rgid = from_kgid_munged(user_ns, c->gid);
	kinfo.euid = from_kuid_munged(user_ns, c->euid);
	kinfo.egid = from_kgid_munged(user_ns, c->egid);
	kinfo.suid = from_kuid_munged(user_ns, c->suid);
	kinfo.sgid = from_kgid_munged(user_ns, c->sgid);
	kinfo.fsuid = from_kuid_munged(user_ns, c->fsuid);
	kinfo.fsgid = from_kgid_munged(user_ns, c->fsgid);
	kinfo.mask |= PIDFD_INFO_CREDS;
	put_cred(c);

#ifdef CONFIG_CGROUPS
	if (!kinfo.cgroupid) {
		struct cgroup *cgrp;

		rcu_read_lock();
		cgrp = task_dfl_cgroup(task);
		kinfo.cgroupid = cgroup_id(cgrp);
		kinfo.mask |= PIDFD_INFO_CGROUPID;
		rcu_read_unlock();
	}
#endif

	/*
	 * Copy pid/tgid last, to reduce the chances the information might be
	 * stale. Note that it is not possible to ensure it will be valid as the
	 * task might return as soon as the copy_to_user finishes, but that's ok
	 * and userspace expects that might happen and can act accordingly, so
	 * this is just best-effort. What we can do however is checking that all
	 * the fields are set correctly, to avoid providing incomplete
	 * information.
	 */

	kinfo.ppid = task_ppid_vnr(task);
	kinfo.tgid = task_tgid_vnr(task);
	kinfo.pid = pid_vnr(pid);
	kinfo.mask |= PIDFD_INFO_PID;

	/*
	 * The task was reaped, or lost @pid to a sub-thread that called exec,
	 * while we were looking at it. Start over: there is exit information
	 * now, or a new task. Don't go by ->thread_pid, exchange_tids()
	 * updates it only after it has moved @pid.
	 */
	if (!pidfs_task_owns_pid(task, pid) || kinfo.tgid == 0) {
		put_task_struct(task);
		task = NULL;
		memset(&kinfo, 0, sizeof(kinfo));
		goto again;
	}

copy_out:
	if (mask & PIDFD_INFO_SUPPORTED_MASK) {
		kinfo.mask |= PIDFD_INFO_SUPPORTED_MASK;
		kinfo.supported_mask = PIDFD_INFO_SUPPORTED;
	}

	/* Only report fields that fit into the caller's struct. */
	if (usize < PIDFD_INFO_SIZE_VER1)
		kinfo.mask &= ~(PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL);
	if (usize < PIDFD_INFO_SIZE_VER2)
		kinfo.mask &= ~PIDFD_INFO_COREDUMP_CODE;
	if (usize < PIDFD_INFO_SIZE_VER3)
		kinfo.mask &= ~PIDFD_INFO_SUPPORTED_MASK;

	/* Are there bits in the return mask not present in PIDFD_INFO_SUPPORTED? */
	WARN_ON_ONCE(~PIDFD_INFO_SUPPORTED & kinfo.mask);
	/*
	 * If userspace and the kernel have the same struct size it can just
	 * be copied. If userspace provides an older struct, only the bits that
	 * userspace knows about will be copied. If userspace provides a new
	 * struct, only the bits that the kernel knows about will be copied.
	 */
	ret = copy_struct_to_user(uinfo, usize, &kinfo, sizeof(kinfo), NULL);
out_put_task:
	if (task)
		put_task_struct(task);
	return ret;
}

static bool pidfs_ioctl_valid(unsigned int cmd)
{
	switch (cmd) {
	case FS_IOC_GETVERSION:
	case PIDFD_GET_CGROUP_NAMESPACE:
	case PIDFD_GET_IPC_NAMESPACE:
	case PIDFD_GET_MNT_NAMESPACE:
	case PIDFD_GET_NET_NAMESPACE:
	case PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE:
	case PIDFD_GET_TIME_NAMESPACE:
	case PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE:
	case PIDFD_GET_UTS_NAMESPACE:
	case PIDFD_GET_USER_NAMESPACE:
	case PIDFD_GET_PID_NAMESPACE:
		return true;
	}

	/* Extensible ioctls require some more careful checks. */
	switch (_IOC_NR(cmd)) {
	case _IOC_NR(PIDFD_GET_INFO):
		/*
		 * Try to prevent performing a pidfd ioctl when someone
		 * erronously mistook the file descriptor for a pidfd.
		 * This is not perfect but will catch most cases.
		 */
		return extensible_ioctl_valid(cmd, PIDFD_GET_INFO, PIDFD_INFO_SIZE_VER0);
	}

	return false;
}

__unsafe static long pidfd_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct task_struct *task = NULL;
	struct nsproxy *__safec_nullable nsp = NULL;
	struct ns_common *__safec_nullable ns_common = NULL;
	int error;
	long ret;

	if (!pidfs_ioctl_valid(cmd))
		return -ENOIOCTLCMD;

	if (cmd == FS_IOC_GETVERSION) {
		__u32 __user *__single argp;

		if (!arg)
			return -EINVAL;

		argp = pidfs_u32_user_ptr(arg);
		return put_user(file_inode(file)->i_generation, argp);
	}

	/* Extensible IOCTL that does not open namespace FDs, take a shortcut */
	if (_IOC_NR(cmd) == _IOC_NR(PIDFD_GET_INFO))
		return pidfd_info(file, cmd, arg);

	task = get_pid_task(pidfd_pid(file), PIDTYPE_PID);
	if (!task)
		return -ESRCH;

	if (arg) {
		ret = -EINVAL;
		goto out_put_task;
	}

	/*
	 * Require the target to be visible in the caller's pid namespace
	 * for operations that grant access to its resources, mirroring
	 * procfs and PIDFD_GET_INFO.
	 */
	if (!pid_in_current_pidns(pidfd_pid(file))) {
		ret = -EREMOTE;
		goto out_put_task;
	}

	/*
	 * We're trying to open a file descriptor to the namespace so perform a
	 * filesystem cred ptrace check. Hold @task's exec_update_lock for the
	 * duration of the ptrace check and the namespace lookup so that the
	 * credentials used for the access decision match those of @task at the
	 * time its namespace is read, preventing a concurrent execve() from
	 * swapping the task's credentials in between the check and the use. We
	 * mirror nsfs behavior.
	 */
	error = down_read_killable(&task->signal->exec_update_lock);
	if (error) {
		ret = error;
		goto out_put_task;
	}

	if (!ptrace_may_access(task, PTRACE_MODE_READ_FSCREDS)) {
		error = -EACCES;
		goto out_unlock;
	}

	task_lock(task);
	nsp = task->nsproxy;
	if (nsp)
		get_nsproxy(nsp);
	task_unlock(task);
	if (!nsp) {
		error = -ESRCH; /* just pretend it didn't exist */
		goto out_unlock;
	}

	switch (cmd) {
	/* Namespaces that hang of nsproxy. */
	case PIDFD_GET_CGROUP_NAMESPACE:
#ifdef CONFIG_CGROUPS
		if (!ns_ref_get(nsp->cgroup_ns))
			break;
		ns_common = to_ns_common(nsp->cgroup_ns);
#endif
		break;
	case PIDFD_GET_IPC_NAMESPACE:
#ifdef CONFIG_IPC_NS
		if (!ns_ref_get(nsp->ipc_ns))
			break;
		ns_common = to_ns_common(nsp->ipc_ns);
#endif
		break;
	case PIDFD_GET_MNT_NAMESPACE:
		if (!ns_ref_get(nsp->mnt_ns))
			break;
		ns_common = to_ns_common(nsp->mnt_ns);
		break;
	case PIDFD_GET_NET_NAMESPACE:
#ifdef CONFIG_NET_NS
		if (!ns_ref_get(nsp->net_ns))
			break;
		ns_common = to_ns_common(nsp->net_ns);
#endif
		break;
	case PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE:
#ifdef CONFIG_PID_NS
		if (!ns_ref_get(nsp->pid_ns_for_children))
			break;
		ns_common = to_ns_common(nsp->pid_ns_for_children);
#endif
		break;
	case PIDFD_GET_TIME_NAMESPACE:
#ifdef CONFIG_TIME_NS
		if (!ns_ref_get(nsp->time_ns))
			break;
		ns_common = to_ns_common(nsp->time_ns);
#endif
		break;
	case PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE:
#ifdef CONFIG_TIME_NS
		if (!ns_ref_get(nsp->time_ns_for_children))
			break;
		ns_common = to_ns_common(nsp->time_ns_for_children);
#endif
		break;
	case PIDFD_GET_UTS_NAMESPACE:
#ifdef CONFIG_UTS_NS
		if (!ns_ref_get(nsp->uts_ns))
			break;
		ns_common = to_ns_common(nsp->uts_ns);
#endif
		break;
	/* Namespaces that don't hang of nsproxy. */
	case PIDFD_GET_USER_NAMESPACE:
#ifdef CONFIG_USER_NS
		rcu_read_lock();
		{
			struct user_namespace *user_ns;

			user_ns = task_cred_xxx(task, user_ns);
			if (ns_ref_get(user_ns))
				ns_common = to_ns_common(user_ns);
		}
		rcu_read_unlock();
#endif
		break;
	case PIDFD_GET_PID_NAMESPACE:
#ifdef CONFIG_PID_NS
		rcu_read_lock();
		{
			struct pid_namespace *pid_ns;

			pid_ns = task_active_pid_ns(task);
			if (ns_ref_get(pid_ns))
				ns_common = to_ns_common(pid_ns);
		}
		rcu_read_unlock();
#endif
		break;
	default:
		error = -ENOIOCTLCMD;
	}

	if (!error && !ns_common)
		error = -EOPNOTSUPP;

out_unlock:
	up_read(&task->signal->exec_update_lock);
	if (nsp)
		put_nsproxy(nsp);
	if (error) {
		ret = error;
		goto out_put_task;
	}
	if (!ns_common) {
		ret = -EOPNOTSUPP;
		goto out_put_task;
	}

	/* open_namespace() unconditionally consumes the reference */
	ret = open_namespace(ns_common);
out_put_task:
	put_task_struct(task);
	return ret;
}

#ifdef CONFIG_COMPAT
static long pidfd_compat_ioctl(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	if (cmd == FS_IOC32_GETVERSION)
		cmd = FS_IOC_GETVERSION;

	return pidfd_ioctl(file, cmd, (unsigned long)compat_ptr(arg));
}
#endif

__unsafe static inline struct pid *pidfs_inode_pid(const struct inode *inode)
{
	return inode->i_private;
}

__unsafe static __always_inline void pidfs_send_sigkill(struct task_struct *task)
{
	do_send_sig_info(SIGKILL,
			 __unsafe_forge_single(struct kernel_siginfo *,
					       SEND_SIG_PRIV),
			 task, PIDTYPE_TGID);
}

static int pidfs_file_release(struct inode *inode, struct file *file)
{
	struct pid *pid = pidfs_inode_pid(inode);
	struct task_struct *task;

	if (!(file->f_flags & PIDFD_AUTOKILL))
		return 0;

	rcu_read_lock();
	task = pid_task(pid, PIDTYPE_TGID);
	if (task && !WARN_ON_ONCE(task->flags & (PF_KTHREAD | PF_USER_WORKER)))
		pidfs_send_sigkill(task);
	rcu_read_unlock();
	return 0;
}

static const struct file_operations pidfs_file_operations = {
	.release	= pidfs_file_release,
	.poll		= pidfd_poll,
#ifdef CONFIG_PROC_FS
	.show_fdinfo	= pidfd_show_fdinfo,
#endif
	.unlocked_ioctl	= pidfd_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl	= pidfd_compat_ioctl,
#endif
};

__unsafe struct pid *pidfd_pid(const struct file *file)
{
	if (file->f_op != &pidfs_file_operations)
		return pidfs_pid_err(-EBADF);
	return pidfs_inode_pid(file_inode(file));
}

/*
 * We're called from release_task(). We know there's at least one
 * reference to struct pid being held that won't be released until the
 * task has been reaped which cannot happen until we're out of
 * release_task().
 *
 * If this struct pid has at least once been referred to by a pidfd then
 * pid->attr will be allocated. If not we mark the struct pid as dead so
 * anyone who is trying to register it with pidfs will fail to do so.
 * Otherwise we would hand out pidfs for reaped tasks without having
 * exit information available.
 *
 * Worst case is that we've filled in the info and the pid gets freed
 * right away in free_pid() when no one holds a pidfd anymore. Since
 * pidfs_exit() currently is placed after exit_task_work() we know that
 * it cannot be us aka the exiting task holding a pidfd to itself.
 */
void pidfs_exit(struct task_struct *tsk)
{
	struct pid *pid = task_pid(tsk);
	struct pidfs_attr *__safec_nullable attr;
#ifdef CONFIG_CGROUPS
	struct cgroup *cgrp;
#endif

	might_sleep();

	/* Synchronize with pidfs_register_pid(). */
	spin_lock_irq(&pid->wait_pidfd.lock);
	attr = pidfs_pid_attr(pid);
	if (!attr) {
		/*
		 * No one ever held a pidfd for this struct pid.
		 * Mark it as dead so no one can add a pidfs
		 * entry anymore. We're about to be reaped and
		 * so no exit information would be available.
		 */
		pidfs_set_attr_dead(pid);
		spin_unlock_irq(&pid->wait_pidfd.lock);
		return;
	}
	spin_unlock_irq(&pid->wait_pidfd.lock);

	if (!attr)
		return;

	/*
	 * If @pid->attr is set someone might still legitimately hold a
	 * pidfd to @pid or someone might concurrently still be getting
	 * a reference to an already stashed dentry from @pid->stashed.
	 * So defer cleaning @pid->attr until the last reference to @pid
	 * is put
	 */

#ifdef CONFIG_CGROUPS
	rcu_read_lock();
	cgrp = task_dfl_cgroup(tsk);
	attr->cgroupid = cgroup_id(cgrp);
	rcu_read_unlock();
#endif
	attr->exit_code = tsk->exit_code;

	/* Ensure that PIDFD_GET_INFO sees either all or nothing. */
	smp_wmb();
	set_bit(PIDFS_ATTR_BIT_EXIT, &attr->attr_mask);
	/*
	 * Whoever sees that the task is unhashed must see the bit, see
	 * pidfd_info(). Taking tasklist_lock does not order the two stores.
	 */
	smp_mb__after_atomic();
}

#ifdef CONFIG_COREDUMP
static void pidfs_coredump_pid(struct pid *pid,
			       const struct coredump_params *cprm)
{
	struct pidfs_attr *__safec_nullable attr;

	attr = READ_ONCE(pid->attr);

	if (!attr) {
		VFS_WARN_ON_ONCE(1);
		return;
	}
	VFS_WARN_ON_ONCE(attr == PIDFS_PID_DEAD);

	/* Note how we were coredumped and that we coredumped. */
	attr->coredump_mask = pidfs_coredump_mask(cprm->dumpable) |
			      PIDFD_COREDUMPED;
	/* If coredumping is set to skip we should never end up here. */
	VFS_WARN_ON_ONCE(attr->coredump_mask & PIDFD_COREDUMP_SKIP);
	/* Expose the signal number and code that caused the coredump. */
	attr->coredump_signal = cprm->siginfo->si_signo;
	attr->coredump_code = cprm->siginfo->si_code;
	smp_wmb();
	set_bit(PIDFS_ATTR_BIT_COREDUMP, &attr->attr_mask);
}

void pidfs_coredump(const struct coredump_params *cprm)
{
	/* The dumping thread's pidfd reports the coredump as well. */
	for (enum pid_type type = PIDTYPE_PID; type <= pids_last(cprm->pid); type++)
		pidfs_coredump_pid(cprm->pid[type], cprm);
}
#endif

__unsafe static struct vfsmount *__safec_nullable pidfs_mnt __ro_after_init;

__unsafe static __always_inline int
pidfs_path_from_stashed(struct pid *pid, bool get_ref, struct path *path)
{
	return path_from_stashed(&pid->stashed, pidfs_mnt,
				 get_ref ? get_pid(pid) : pid, path);
}

/*
 * The vfs falls back to simple_setattr() if i_op->setattr() isn't
 * implemented. Let's reject it completely until we have a clean
 * permission concept for pidfds.
 */
__unsafe static int pidfs_setattr(const struct mnt_idmap *idmap, struct dentry *dentry,
				  struct iattr *attr)
{
	return anon_inode_setattr(idmap, dentry, attr);
}

__unsafe static int pidfs_getattr(const struct mnt_idmap *idmap, const struct path *path,
				  struct kstat *stat, u32 request_mask,
				  unsigned int query_flags)
{
	return anon_inode_getattr(idmap, path, stat, request_mask, query_flags);
}

__unsafe static ssize_t pidfs_listxattr(struct dentry *dentry, char *buf, size_t size)
{
	struct inode *inode = d_inode(dentry);
	struct pid *pid = pidfs_inode_pid(inode);
	struct pidfs_attr *__safec_nullable attr = pid->attr;

	if (!attr || IS_ERR(attr))
		return -EINVAL;

	return simple_xattr_list(inode, &attr->xattrs, buf, size);
}

static const struct inode_operations pidfs_inode_operations = {
	.getattr	= pidfs_getattr,
	.setattr	= pidfs_setattr,
	.listxattr	= pidfs_listxattr,
};

__unsafe static void pidfs_evict_inode(struct inode *inode)
{
	struct pid *pid = pidfs_inode_pid(inode);

	clear_inode(inode);
	put_pid(pid);
}

static const struct super_operations pidfs_sops = {
	.drop_inode	= inode_just_drop,
	.evict_inode	= pidfs_evict_inode,
	.statfs		= simple_statfs,
};

/*
 * 'lsof' has knowledge of out historical anon_inode use, and expects
 * the pidfs dentry name to start with 'anon_inode'.
 */
__unsafe static char *pidfs_dname(struct dentry *dentry, char *buffer, int buflen)
{
	return dynamic_dname(buffer, buflen, "anon_inode:[pidfd]");
}

const struct dentry_operations pidfs_dentry_operations = {
	.d_dname	= pidfs_dname,
	.d_prune	= stashed_dentry_prune,
};

__unsafe static __always_inline void pidfs_fh_write_u64(u32 *fh, u64 ino)
{
#ifdef __SAFE_C__
	memcpy(__unsafe_forge_bidi_indexable(void *, fh, sizeof(ino)),
	       &ino, sizeof(ino));
#else
	*(u64 *)fh = ino;
#endif
}

static int pidfs_encode_fh(struct inode *inode, u32 *fh, int *max_len,
			   struct inode *parent)
{
	const struct pid *pid = pidfs_inode_pid(inode);

	if (*max_len < 2) {
		*max_len = 2;
		return FILEID_INVALID;
	}

	*max_len = 2;
	pidfs_fh_write_u64(fh, pid->ino);
	return FILEID_KERNFS;
}

/* Find a struct pid based on the inode number. */
__unsafe static struct pid *__safec_nullable pidfs_ino_get_pid(u64 ino)
{
	struct pid *__safec_nullable __single pid;
	struct pidfs_attr *__safec_nullable attr;

	rcu_read_lock();
	pid = rhashtable_lookup(&pidfs_ino_ht, &ino, pidfs_ino_ht_params);
	if (!pid)
		goto out_unlock;
	attr = READ_ONCE(pid->attr);
	if (!attr || IS_ERR(attr)) {
		pid = NULL;
		goto out_unlock;
	}
	if (test_bit(PIDFS_ATTR_BIT_EXIT, &attr->attr_mask)) {
		pid = NULL;
		goto out_unlock;
	}
	/* Within our pid namespace hierarchy? */
	if (pid_vnr(pid) == 0) {
		pid = NULL;
		goto out_unlock;
	}
	pid = get_pid(pid);
out_unlock:
	rcu_read_unlock();
	return pid;
}

__unsafe static struct dentry *__safec_nullable pidfs_fh_to_dentry(struct super_block *sb,
							 struct fid *fid, int fh_len,
							 int fh_type)
{
	int ret;
	u64 pid_ino;
	struct path path;
	struct pid *__safec_nullable __single pid;

	if (fh_len < 2)
		return pidfs_dentry_null();

	switch (fh_type) {
	case FILEID_KERNFS:
		memcpy(&pid_ino, fid, sizeof(pid_ino));
		break;
	default:
		return pidfs_dentry_null();
	}

	pid = pidfs_ino_get_pid(pid_ino);
	if (!pid)
		return pidfs_dentry_null();

	ret = pidfs_path_from_stashed(pid, false, &path);
	if (ret < 0)
		return pidfs_dentry_err(ret);

	VFS_WARN_ON_ONCE(!pidfs_pid_attr(pid));

	mntput(path.mnt);
	return path.dentry;
}

static struct file *pidfs_dentry_open(const struct path *path,
				      unsigned int flags,
				      const struct cred *cred)
{
	struct file *file;

	/* pidfds are always O_RDWR. */
	file = dentry_open(path, flags | O_RDWR, cred);
	/* do_dentry_open() strips O_EXCL and O_TRUNC. */
	if (!IS_ERR(file))
		file->f_flags |= flags & (PIDFD_THREAD | PIDFD_AUTOKILL);
	return file;
}

/*
 * Make sure that we reject any nonsensical flags that users pass via
 * open_by_handle_at(). Note that PIDFD_THREAD is defined as O_EXCL, and
 * PIDFD_NONBLOCK as O_NONBLOCK.
 */
#define VALID_FILE_HANDLE_OPEN_FLAGS \
	(O_RDONLY | O_WRONLY | O_RDWR | O_NONBLOCK | O_CLOEXEC | O_EXCL)

static int pidfs_export_permission(struct handle_to_path_ctx *ctx,
				   unsigned int oflags)
{
	if (oflags & ~(VALID_FILE_HANDLE_OPEN_FLAGS | O_LARGEFILE))
		return -EINVAL;

	/*
	 * pidfd_ino_get_pid() will verify that the struct pid is part
	 * of the caller's pid namespace hierarchy. No further
	 * permission checks are needed.
	 */
	return 0;
}

__unsafe static struct file *pidfs_export_open(const struct path *path, unsigned int oflags)
{
	/*
	 * Opening via file handle may never raise PIDFD_AUTOKILL. That can
	 * only be done at task creation!
	 */
	if (WARN_ON_ONCE(oflags & PIDFD_AUTOKILL))
		return pidfs_file_err(-EINVAL);
	/* Clear O_LARGEFILE as open_by_handle_at() forces it. */
	return pidfs_dentry_open(path, oflags & ~O_LARGEFILE, current_cred());
}

static const struct export_operations pidfs_export_operations = {
	.encode_fh	= pidfs_encode_fh,
	.fh_to_dentry	= pidfs_fh_to_dentry,
	.open		= pidfs_export_open,
	.permission	= pidfs_export_permission,
};

__unsafe static int pidfs_init_inode(struct inode *inode, void *data)
{
	const struct pid *__single pid = data;

	inode->i_private = data;
	inode->i_flags |= S_PRIVATE | S_ANON_INODE;
	/* We allow to set xattrs. */
	inode->i_flags &= ~S_IMMUTABLE;
	inode->i_mode |= S_IRWXU;
	inode->i_op = &pidfs_inode_operations;
	inode->i_fop = &pidfs_file_operations;
	inode->i_ino = pidfs_ino(pid->ino);
	inode->i_generation = pidfs_gen(pid->ino);
	return 0;
}

__unsafe static void pidfs_put_data(void *data)
{
	struct pid *__single pid = data;
	put_pid(pid);
}

__unsafe static inline bool pidfs_attr_is_dead(const struct pidfs_attr *__safec_nullable attr)
{
	return attr == PIDFS_PID_DEAD;
}

/**
 * pidfs_register_pid_gfp - register a struct pid in pidfs with custom GFP
 * flags
 * @pid: pid to pin
 * @gfp: GFP flags for memory allocation
 *
 * Register a struct pid in pidfs with custom GFP flags.
 *
 * Return: On success zero, on error a negative error code is returned.
 */
__unsafe static __always_inline int
pidfs_register_pid_gfp_impl(struct pid *pid, gfp_t gfp)
{
	struct pidfs_attr *__safec_nullable __single new_attr = NULL;
	struct pidfs_attr *__safec_nullable attr;
	int ret = 0;

	might_sleep();

	if (!pid)
		return 0;

	attr = pidfs_read_attr(pid);
	if (unlikely(pidfs_attr_is_dead(attr)))
		return -ESRCH;
	if (attr)
		return 0;

	new_attr = pidfs_alloc_attr(gfp);
	if (!new_attr)
		return -ENOMEM;

	INIT_LIST_HEAD_RCU(&new_attr->xattrs);

	/* Synchronize with pidfs_exit(). */
	spin_lock_irq(&pid->wait_pidfd.lock);
	attr = pidfs_pid_attr(pid);
	if (unlikely(pidfs_attr_is_dead(attr))) {
		ret = -ESRCH;
		goto out_unlock;
	}
	if (unlikely(attr))
		goto out_unlock;

	pidfs_set_attr(pid, new_attr);
	new_attr = NULL;
out_unlock:
	spin_unlock_irq(&pid->wait_pidfd.lock);
	kfree(new_attr);
	return ret;
}

int pidfs_register_pid_gfp(struct pid *pid, gfp_t gfp)
{
	return pidfs_register_pid_gfp_impl(pid, gfp);
}

/* Register the pids up to pid type @last of @pids in pidfs. */
__unsafe int __pidfs_register_pids(struct pid *const *pids, enum pid_type last)
{
#ifdef __SAFE_C__
	struct pid *const *apids;
#endif

	if (WARN_ON_ONCE(last >= PIDTYPE_MAX))
		return -EINVAL;

#ifdef __SAFE_C__
	apids = __unsafe_forge_bidi_indexable(struct pid *const *, pids,
					      (last + 1) * sizeof(*pids));
#endif

	for (enum pid_type type = PIDTYPE_PID; type <= last; type++) {
#ifdef __SAFE_C__
		int ret = pidfs_register_pid(apids[type]);
#else
		int ret = pidfs_register_pid(pids[type]);
#endif

		if (unlikely(ret))
			return ret;
	}

	return 0;
}

__unsafe static struct dentry *pidfs_stash_dentry(struct dentry **stashed,
						  struct dentry *dentry)
{
	int ret;
	struct pid *pid = pidfs_inode_pid(d_inode(dentry));

	VFS_WARN_ON_ONCE(stashed != &pid->stashed);

	ret = pidfs_register_pid(pid);
	if (ret)
		return pidfs_dentry_err(ret);

	return stash_dentry(stashed, dentry);
}

static const struct stashed_operations pidfs_stashed_ops = {
	.stash_dentry	= pidfs_stash_dentry,
	.init_inode	= pidfs_init_inode,
	.put_data	= pidfs_put_data,
};

__unsafe static int pidfs_xattr_get(const struct xattr_handler *handler,
			   struct dentry *unused, struct inode *inode,
			   const char *suffix, void *value, size_t size)
{
	struct pid *pid = pidfs_inode_pid(inode);
	struct pidfs_attr *__safec_nullable attr = pidfs_pid_attr(pid);
	const char *name = xattr_full_name(handler, suffix);

	if (!attr || IS_ERR(attr))
		return -EINVAL;

	return simple_xattr_get(&pidfs_xa_cache, &attr->xattrs, name, value, size);
}

__unsafe static int pidfs_xattr_set(const struct xattr_handler *handler,
			   const struct mnt_idmap *idmap, struct dentry *unused,
			   struct inode *inode, const char *suffix,
			   const void *value, size_t size, int flags)
{
	struct pid *pid = pidfs_inode_pid(inode);
	struct pidfs_attr *__safec_nullable attr = pidfs_pid_attr(pid);
	const char *name = xattr_full_name(handler, suffix);
	struct simple_xattr *old_xattr;

	if (!attr || IS_ERR(attr))
		return -EINVAL;

	/* Ensure we're the only one to set @attr->xattrs. */
	WARN_ON_ONCE(!inode_is_locked(inode));

	old_xattr = simple_xattr_set(&pidfs_xa_cache, &attr->xattrs, name, value, size, flags);
	if (IS_ERR(old_xattr))
		return PTR_ERR(old_xattr);

	simple_xattr_free_rcu(old_xattr);
	return 0;
}

static const struct xattr_handler pidfs_trusted_xattr_handler = {
	.prefix = XATTR_TRUSTED_PREFIX,
	.get	= pidfs_xattr_get,
	.set	= pidfs_xattr_set,
};

static const struct xattr_handler *__safec_nullable const pidfs_xattr_handlers[] = {
	&pidfs_trusted_xattr_handler,
	NULL
};

__unsafe static int pidfs_init_fs_context(struct fs_context *fc)
{
	struct pseudo_fs_context *ctx;

	ctx = init_pseudo(fc, PID_FS_MAGIC);
	if (!ctx)
		return -ENOMEM;

	ctx->s_d_flags |= DCACHE_DONTCACHE;
	ctx->ops = &pidfs_sops;
	ctx->eops = &pidfs_export_operations;
	ctx->dops = &pidfs_dentry_operations;
	ctx->xattr = pidfs_xattr_handlers;
	fc->s_fs_info = (void *)&pidfs_stashed_ops;
	return 0;
}

__unsafe static struct file_system_type pidfs_type = {
	.name			= "pidfs",
	.init_fs_context	= pidfs_init_fs_context,
	.kill_sb		= kill_anon_super,
};

__unsafe struct file *pidfs_alloc_file(struct pid *pid, unsigned int flags)
{
	struct path path = {};
	struct file *file;
	int ret;

	/*
	 * Ensure that internal pidfd flags don't overlap with each
	 * other or with uapi pidfd flags.
	 */
	BUILD_BUG_ON(hweight32(PIDFD_THREAD | PIDFD_NONBLOCK |
				PIDFD_STALE | PIDFD_AUTOKILL) != 4);

	ret = pidfs_path_from_stashed(pid, true, &path);
	if (ret < 0)
		return pidfs_file_err(ret);

	VFS_WARN_ON_ONCE(!pidfs_pid_attr(pid));

	flags &= ~PIDFD_STALE;
	file = pidfs_dentry_open(&path, flags, current_cred());
	path_put(&path);
	return file;
}

__unsafe static __always_inline void pidfs_init_impl(void)
{
	struct vfsmount *mnt;

	if (rhashtable_init(&pidfs_ino_ht, &pidfs_ino_ht_params))
		panic("Failed to initialize pidfs hashtable");

	pidfs_attr_cachep = kmem_cache_create("pidfs_attr_cache",
					      sizeof(struct pidfs_attr),
					      0,
					      (SLAB_HWCACHE_ALIGN |
					       SLAB_RECLAIM_ACCOUNT |
					       SLAB_ACCOUNT | SLAB_PANIC),
					      NULL);

	mnt = kern_mount(&pidfs_type);
	if (IS_ERR(mnt))
		panic("Failed to mount pidfs pseudo filesystem");

	pidfs_mnt = mnt;
	pidfs_root_path.mnt = mnt;
	pidfs_root_path.dentry = mnt->mnt_root;
}

void __init pidfs_init(void)
{
	pidfs_init_impl();
}

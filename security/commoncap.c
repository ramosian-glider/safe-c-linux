// SPDX-License-Identifier: GPL-2.0-or-later
/* Common capabilities, needed by capability.o.
 */

#include <linux/capability.h>
#include <linux/audit.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/lsm_hooks.h>
#include <linux/file.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/pagemap.h>
#include <linux/swap.h>
#include <linux/skbuff.h>
#include <linux/netlink.h>
#include <linux/ptrace.h>
#include <linux/xattr.h>
#include <linux/hugetlb.h>
#include <linux/mount.h>
#include <linux/sched.h>
#include <linux/prctl.h>
#include <linux/securebits.h>
#include <linux/user_namespace.h>
#include <linux/binfmts.h>
#include <linux/personality.h>
#include <linux/mnt_idmapping.h>
#include <uapi/linux/lsm.h>

#define CREATE_TRACE_POINTS
#include <trace/events/capability.h>

#ifdef __SAFE_C__
static __always_inline struct user_namespace *__safec_nullable
__safec_ns_parent(const struct user_namespace *ns)
{
	struct user_namespace *__safec_nullable p;

	__unsafe { p = ns->parent; }
	return p;
}

static __always_inline struct cred *__safec_nullable
__safec_bprm_cred(const struct linux_binprm *bprm)
{
	struct cred *__safec_nullable p;

	__unsafe { p = bprm->cred; }
	return p;
}

__unsafe static __always_inline struct user_namespace *
__safec_dentry_user_ns(const struct dentry *dentry)
{
	return dentry->d_sb->s_user_ns;
}

__unsafe static __always_inline struct user_namespace *
__safec_inode_user_ns(const struct inode *inode)
{
	return inode->i_sb->s_user_ns;
}

__unsafe static __always_inline struct user_namespace *
__safec_cred_user_ns(const struct cred *cred)
{
	return cred->user_ns;
}

__unsafe static __always_inline const struct cred *_Static
__safec_current_cred(void)
{
	return current_cred();
}

__unsafe static __always_inline kuid_t
safec_make_kuid(const struct user_namespace *targ, uid_t uid)
{
	return make_kuid((struct user_namespace *)targ, uid);
}

__unsafe static __always_inline vfsuid_t
safec_make_vfsuid(const struct mnt_idmap *idmap,
		  const struct user_namespace *fs_ns, kuid_t kuid)
{
	return make_vfsuid(idmap, (struct user_namespace *)fs_ns, kuid);
}

__unsafe static __always_inline uid_t
safec_from_kuid_current_ns(kuid_t kuid)
{
	return from_kuid(current_user_ns(), kuid);
}

__unsafe static __always_inline bool
safec_current_ns_capable(int cap)
{
	return ns_capable(current_user_ns(), cap);
}

__unsafe static __always_inline const struct cred *_Static
__safec_task_cred(const struct task_struct *p)
{
	return __task_cred(p);
}

__unsafe static __always_inline bool __safec_issecure(unsigned int mode)
{
	return issecure(mode);
}

__unsafe static __always_inline bool
__safec_cap_ambient_ok(const struct cred *cred)
{
	return cap_ambient_invariant_ok(cred);
}

__unsafe static __always_inline struct inode *__safec_nullable
__safec_d_backing_inode(const struct dentry *dentry)
{
	return d_backing_inode(dentry);
}

__unsafe static __always_inline void __safec_set_current_flags(unsigned int flag)
{
	current->flags |= flag;
}
#endif

/*
 * If a non-root user executes a setuid-root binary in
 * !secure(SECURE_NOROOT) mode, then we raise capabilities.
 * However if fE is also set, then the intent is for only
 * the file capabilities to be applied, and the setuid-root
 * bit is left on either to change the uid (plausible) or
 * to get full privilege on a kernel without file capabilities
 * support.  So in that case we do not raise capabilities.
 *
 * Warn if that happens, once per boot.
 */
static void warn_setuid_and_fcaps_mixed(const char *fname)
{
#ifdef __SAFE_C__
	static _Atomic int warned;
#else
	static int warned;
#endif
	if (!warned) {
		printk(KERN_INFO "warning: `%s' has both setuid-root and"
			" effective capabilities. Therefore not raising all"
			" capabilities.\n", fname);
		warned = 1;
	}
}

#ifdef __SAFE_C__
static void
safec_warn_setuid_and_fcaps_mixed(const struct linux_binprm *bprm)
{
	__unsafe {
		warn_setuid_and_fcaps_mixed(bprm->filename);
	}
}
#endif

/**
 * cap_capable_helper - Determine whether a task has a particular effective
 * capability.
 * @cred: The credentials to use
 * @target_ns:  The user namespace of the resource being accessed
 * @cred_ns:  The user namespace of the credentials
 * @cap: The capability to check for
 *
 * Determine whether the nominated task has the specified capability amongst
 * its effective set, returning 0 if it does, -ve if it does not.
 *
 * See cap_capable for more details.
 */
static inline int cap_capable_helper(const struct cred *cred,
				     struct user_namespace *target_ns,
				     const struct user_namespace *cred_ns,
				     int cap)
{
#ifdef __SAFE_C__
	struct user_namespace *__safec_nullable ns = target_ns;
#else
	struct user_namespace *ns = target_ns;
#endif

	/* See if cred has the capability in the target user namespace
	 * by examining the target user namespace and all of the target
	 * user namespace's parents.
	 */
	for (;;) {
#ifdef __SAFE_C__
		if (unlikely(!ns))
			return -EPERM;
#endif
		/* Do we have the necessary capabilities? */
		if (likely(ns == cred_ns))
			return cap_raised(cred->cap_effective, cap) ? 0 : -EPERM;

		/*
		 * If we're already at a lower level than we're looking for,
		 * we're done searching.
		 */
		if (ns->level <= cred_ns->level)
			return -EPERM;

		/* 
		 * The owner of the user namespace in the parent of the
		 * user namespace has all caps.
		 */
#ifdef __SAFE_C__
		if ((__safec_ns_parent(ns) == cred_ns) && uid_eq(ns->owner, cred->euid))
			return 0;

		/*
		 * If you have a capability in a parent user ns, then you have
		 * it over all children user namespaces as well.
		 */
		ns = __safec_ns_parent(ns);
#else
		if ((ns->parent == cred_ns) && uid_eq(ns->owner, cred->euid))
			return 0;

		/*
		 * If you have a capability in a parent user ns, then you have
		 * it over all children user namespaces as well.
		 */
		ns = ns->parent;
#endif
	}

	/* We never get here */
}

/**
 * cap_capable - Determine whether a task has a particular effective capability
 * @cred: The credentials to use
 * @target_ns:  The user namespace of the resource being accessed
 * @cap: The capability to check for
 * @opts: Bitmask of options defined in include/linux/security.h (unused)
 *
 * Determine whether the nominated task has the specified capability amongst
 * its effective set, returning 0 if it does, -ve if it does not.
 *
 * NOTE WELL: cap_capable() has reverse semantics to the capable() call
 * and friends. That is cap_capable() returns an int 0 when a task has
 * a capability, while the kernel's capable(), has_ns_capability(),
 * has_ns_capability_noaudit(), and has_capability_noaudit() return a
 * bool true (1) for this case.
 */
int cap_capable(const struct cred *cred, struct user_namespace *target_ns,
		int cap, unsigned int opts)
{
#ifdef __SAFE_C__
	const struct user_namespace *cred_ns = __safec_cred_user_ns(cred);
#else
	const struct user_namespace *cred_ns = cred->user_ns;
#endif
	int ret = cap_capable_helper(cred, target_ns, cred_ns, cap);

	trace_cap_capable(cred, target_ns, cred_ns, cap, ret);
	return ret;
}

/**
 * cap_settime - Determine whether the current process may set the system clock
 * @ts: The time to set
 * @tz: The timezone to set
 *
 * Determine whether the current process may set the system clock and timezone
 * information, returning 0 if permission granted, -ve if denied.
 */
int cap_settime(const struct timespec64 *ts,
		const struct timezone *__safec_nullable tz)
{
	if (!capable(CAP_SYS_TIME))
		return -EPERM;
	return 0;
}

/**
 * cap_ptrace_access_check - Determine whether the current process may access
 *			   another
 * @child: The process to be accessed
 * @mode: The mode of attachment.
 *
 * If we are in the same or an ancestor user_ns and have all the target
 * task's capabilities, then ptrace access is allowed.
 * If we have the ptrace capability to the target user_ns, then ptrace
 * access is allowed.
 * Else denied.
 *
 * Determine whether a process may access another, returning 0 if permission
 * granted, -ve if denied.
 */
int cap_ptrace_access_check(struct task_struct *child, unsigned int mode)
{
	int ret = 0;
	const struct cred *cred, *child_cred;
	const kernel_cap_t *caller_caps;

	rcu_read_lock();
#ifdef __SAFE_C__
	cred = __safec_current_cred();
	child_cred = __safec_task_cred(child);
#else
	cred = current_cred();
	child_cred = __task_cred(child);
#endif
	if (mode & PTRACE_MODE_FSCREDS)
		caller_caps = &cred->cap_effective;
	else
		caller_caps = &cred->cap_permitted;
#ifdef __SAFE_C__
	if (__safec_cred_user_ns(cred) == __safec_cred_user_ns(child_cred) &&
	    cap_issubset(child_cred->cap_permitted, *caller_caps))
		goto out;
	if (ns_capable(__safec_cred_user_ns(child_cred), CAP_SYS_PTRACE))
		goto out;
#else
	if (cred->user_ns == child_cred->user_ns &&
	    cap_issubset(child_cred->cap_permitted, *caller_caps))
		goto out;
	if (ns_capable(child_cred->user_ns, CAP_SYS_PTRACE))
		goto out;
#endif
	ret = -EPERM;
out:
	rcu_read_unlock();
	return ret;
}

/**
 * cap_ptrace_traceme - Determine whether another process may trace the current
 * @parent: The task proposed to be the tracer
 *
 * If parent is in the same or an ancestor user_ns and has all current's
 * capabilities, then ptrace access is allowed.
 * If parent has the ptrace capability to current's user_ns, then ptrace
 * access is allowed.
 * Else denied.
 *
 * Determine whether the nominated task is permitted to trace the current
 * process, returning 0 if permission is granted, -ve if denied.
 */
int cap_ptrace_traceme(struct task_struct *parent)
{
	int ret = 0;
	const struct cred *cred, *child_cred;

	rcu_read_lock();
#ifdef __SAFE_C__
	cred = __safec_task_cred(parent);
	child_cred = __safec_current_cred();
	if (__safec_cred_user_ns(cred) == __safec_cred_user_ns(child_cred) &&
	    cap_issubset(child_cred->cap_permitted, cred->cap_permitted))
		goto out;
	if (has_ns_capability(parent, __safec_cred_user_ns(child_cred), CAP_SYS_PTRACE))
		goto out;
#else
	cred = __task_cred(parent);
	child_cred = current_cred();
	if (cred->user_ns == child_cred->user_ns &&
	    cap_issubset(child_cred->cap_permitted, cred->cap_permitted))
		goto out;
	if (has_ns_capability(parent, child_cred->user_ns, CAP_SYS_PTRACE))
		goto out;
#endif
	ret = -EPERM;
out:
	rcu_read_unlock();
	return ret;
}

/**
 * cap_capget - Retrieve a task's capability sets
 * @target: The task from which to retrieve the capability sets
 * @effective: The place to record the effective set
 * @inheritable: The place to record the inheritable set
 * @permitted: The place to record the permitted set
 *
 * This function retrieves the capabilities of the nominated task and returns
 * them to the caller.
 */
int cap_capget(const struct task_struct *target, kernel_cap_t *effective,
	       kernel_cap_t *inheritable, kernel_cap_t *permitted)
{
	const struct cred *cred;

	/* Derived from kernel/capability.c:sys_capget. */
	rcu_read_lock();
#ifdef __SAFE_C__
	cred = __safec_task_cred(target);
#else
	cred = __task_cred(target);
#endif
	*effective   = cred->cap_effective;
	*inheritable = cred->cap_inheritable;
	*permitted   = cred->cap_permitted;
	rcu_read_unlock();
	return 0;
}

/*
 * Determine whether the inheritable capabilities are limited to the old
 * permitted set.  Returns 1 if they are limited, 0 if they are not.
 */
static inline int cap_inh_is_capped(void)
{
	/* they are so limited unless the current task has the CAP_SETPCAP
	 * capability
	 */
#ifdef __SAFE_C__
	const struct cred *cred = __safec_current_cred();

	if (cap_capable(cred, __safec_cred_user_ns(cred),
			CAP_SETPCAP, CAP_OPT_NONE) == 0)
		return 0;
#else
	if (cap_capable(current_cred(), current_cred()->user_ns,
			CAP_SETPCAP, CAP_OPT_NONE) == 0)
		return 0;
#endif
	return 1;
}

/**
 * cap_capset - Validate and apply proposed changes to current's capabilities
 * @new: The proposed new credentials; alterations should be made here
 * @old: The current task's current credentials
 * @effective: A pointer to the proposed new effective capabilities set
 * @inheritable: A pointer to the proposed new inheritable capabilities set
 * @permitted: A pointer to the proposed new permitted capabilities set
 *
 * This function validates and applies a proposed mass change to the current
 * process's capability sets.  The changes are made to the proposed new
 * credentials, and assuming no error, will be committed by the caller of LSM.
 */
int cap_capset(struct cred *new,
	       const struct cred *old,
	       const kernel_cap_t *effective,
	       const kernel_cap_t *inheritable,
	       const kernel_cap_t *permitted)
{
	if (cap_inh_is_capped() &&
	    !cap_issubset(*inheritable,
			  cap_combine(old->cap_inheritable,
				      old->cap_permitted)))
		/* incapable of using this inheritable set */
		return -EPERM;

	if (!cap_issubset(*inheritable,
			  cap_combine(old->cap_inheritable,
				      old->cap_bset)))
		/* no new pI capabilities outside bounding set */
		return -EPERM;

	/* verify restrictions on target's new Permitted set */
	if (!cap_issubset(*permitted, old->cap_permitted))
		return -EPERM;

	/* verify the _new_Effective_ is a subset of the _new_Permitted_ */
	if (!cap_issubset(*effective, *permitted))
		return -EPERM;

	new->cap_effective   = *effective;
	new->cap_inheritable = *inheritable;
	new->cap_permitted   = *permitted;

	/*
	 * Mask off ambient bits that are no longer both permitted and
	 * inheritable.
	 */
	new->cap_ambient = cap_intersect(new->cap_ambient,
					 cap_intersect(*permitted,
						       *inheritable));
#ifdef __SAFE_C__
	if (WARN_ON(!__safec_cap_ambient_ok(new)))
#else
	if (WARN_ON(!cap_ambient_invariant_ok(new)))
#endif
		return -EINVAL;
	return 0;
}

/**
 * cap_inode_need_killpriv - Determine if inode change affects privileges
 * @dentry: The inode/dentry in being changed with change marked ATTR_KILL_PRIV
 *
 * Determine if an inode having a change applied that's marked ATTR_KILL_PRIV
 * affects the security markings on that inode, and if it is, should
 * inode_killpriv() be invoked or the change rejected.
 *
 * Return: 1 if security.capability has a value, meaning inode_killpriv()
 * is required, 0 otherwise, meaning inode_killpriv() is not required.
 */
__unsafe static __always_inline int
__safec_cap_getxattr_size(const struct dentry *dentry, const struct inode *inode)
{
	return __vfs_getxattr((struct dentry *)dentry, (struct inode *)inode,
			      XATTR_NAME_CAPS, NULL, 0);
}

int cap_inode_need_killpriv(struct dentry *dentry)
{
#ifdef __SAFE_C__
	struct inode *__safec_nullable inode = __safec_d_backing_inode(dentry);
#else
	struct inode *inode = d_backing_inode(dentry);
#endif
	int error;

#ifdef __SAFE_C__
	if (!inode)
		return 0;
	error = __safec_cap_getxattr_size(dentry, inode);
#else
	error = __vfs_getxattr(dentry, inode, XATTR_NAME_CAPS, NULL, 0);
#endif
	return error > 0;
}

/**
 * cap_inode_killpriv - Erase the security markings on an inode
 *
 * @idmap:	idmap of the mount the inode was found from
 * @dentry:	The inode/dentry to alter
 *
 * Erase the privilege-enhancing security markings on an inode.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then
 * take care to map the inode according to @idmap before checking
 * permissions. On non-idmapped mounts or if permission checking is to be
 * performed on the raw inode simply pass @nop_mnt_idmap.
 *
 * Return: 0 if successful, -ve on error.
 */
int cap_inode_killpriv(const struct mnt_idmap *idmap, struct dentry *dentry)
{
	int error;

	error = __vfs_removexattr(idmap, dentry, XATTR_NAME_CAPS);
	if (error == -EOPNOTSUPP)
		error = 0;
	return error;
}

/**
 * kuid_root_in_ns - check whether the given kuid is root in the given ns
 * @kuid: the kuid to be tested
 * @ns: the user namespace to test against
 *
 * Returns true if @kuid represents the root user in @ns, false otherwise.
 */
static bool kuid_root_in_ns(kuid_t kuid, struct user_namespace *ns)
{
#ifdef __SAFE_C__
	for (; ns; ns = __safec_ns_parent(ns)) {
#else
	for (;; ns = ns->parent) {
#endif
		if (from_kuid(ns, kuid) == 0)
			return true;
		if (ns == &init_user_ns)
			break;
	}

	return false;
}

#ifdef __SAFE_C__
__unsafe static __always_inline bool
safec_kuid_root_in_current_ns(kuid_t kuid)
{
	return kuid_root_in_ns(kuid, current_user_ns());
}
#endif

static bool vfsuid_root_in_currentns(vfsuid_t vfsuid)
{
	kuid_t kuid;

	if (!vfsuid_valid(vfsuid))
		return false;
	kuid = vfsuid_into_kuid(vfsuid);
#ifdef __SAFE_C__
	return safec_kuid_root_in_current_ns(kuid);
#else
	return kuid_root_in_ns(kuid, current_user_ns());
#endif
}

static __u32 sansflags(__u32 m)
{
	return m & ~VFS_CAP_FLAGS_EFFECTIVE;
}

static bool is_v2header(int size, const struct vfs_cap_data *cap)
{
	if (size != XATTR_CAPS_SZ_2)
		return false;
	return sansflags(le32_to_cpu(cap->magic_etc)) == VFS_CAP_REVISION_2;
}

static bool is_v3header(int size, const struct vfs_cap_data *cap)
{
	if (size != XATTR_CAPS_SZ_3)
		return false;
	return sansflags(le32_to_cpu(cap->magic_etc)) == VFS_CAP_REVISION_3;
}

/*
 * getsecurity: We are called for security.* before any attempt to read the
 * xattr from the inode itself.
 *
 * This gives us a chance to read the on-disk value and convert it.  If we
 * return -EOPNOTSUPP, then vfs_getxattr() will call the i_op handler.
 *
 * Note we are not called by vfs_getxattr_alloc(), but that is only called
 * by the integrity subsystem, which really wants the unconverted values -
 * so that's good.
 */
#ifdef __SAFE_C__
__unsafe static int
safec_vfs_getxattr_alloc_caps(const struct mnt_idmap *idmap,
			      struct dentry *dentry,
			      void *_Unchecked __single __safec_nullable *buf_out)
{
	char *__single __safec_nullable tmp = NULL;
	int size = vfs_getxattr_alloc(idmap, dentry, XATTR_NAME_CAPS, &tmp,
				      sizeof(struct vfs_ns_cap_data), GFP_NOFS);

	*buf_out = tmp;
	return size;
}

__unsafe static int
safec_parse_tmpbuf_caps(int size, void *_Unchecked __single tmpbuf,
			uid_t *root_out, bool *has_v3_out)
{
	struct vfs_cap_data *__single cap = tmpbuf;

	if (is_v2header(size, cap)) {
		*root_out = 0;
		*has_v3_out = false;
		return 0;
	}
	if (is_v3header(size, cap)) {
		struct vfs_ns_cap_data *__single v3 = tmpbuf;

		*root_out = le32_to_cpu(v3->rootid);
		*has_v3_out = true;
		return 0;
	}
	return -EINVAL;
}

__unsafe static int
safec_store_getsecurity_v3(void *_Unchecked *buffer,
			   void *_Unchecked __single tmpbuf,
			   bool has_v3, uid_t mappedroot, bool alloc)
{
	int size = sizeof(struct vfs_ns_cap_data);

	if (alloc) {
		struct vfs_ns_cap_data *__single out_nscap;

		if (!has_v3) {
			struct vfs_cap_data *__single cap = tmpbuf;
			struct vfs_ns_cap_data *__single new_nscap;
			u32 nsmagic, magic;

			new_nscap = kzalloc(size, GFP_ATOMIC);
			if (!new_nscap) {
				kfree(tmpbuf);
				return -ENOMEM;
			}
			nsmagic = VFS_CAP_REVISION_3;
			magic = le32_to_cpu(cap->magic_etc);
			if (magic & VFS_CAP_FLAGS_EFFECTIVE)
				nsmagic |= VFS_CAP_FLAGS_EFFECTIVE;
			memcpy(&new_nscap->data, &cap->data,
			       sizeof(__le32) * 2 * VFS_CAP_U32);
			new_nscap->magic_etc = cpu_to_le32(nsmagic);
			out_nscap = new_nscap;
			kfree(tmpbuf);
		} else {
			out_nscap = tmpbuf;
		}
		out_nscap->rootid = cpu_to_le32(mappedroot);
		*buffer = out_nscap;
	} else {
		kfree(tmpbuf);
	}
	return size;
}

__unsafe static int
safec_store_getsecurity_v2(void *_Unchecked *buffer,
			   void *_Unchecked __single tmpbuf,
			   bool has_v3, bool alloc)
{
	int size = sizeof(struct vfs_cap_data);

	if (alloc) {
		struct vfs_cap_data *__single out_cap;

		if (has_v3) {
			struct vfs_ns_cap_data *__single nscap = tmpbuf;
			struct vfs_cap_data *__single new_cap;
			u32 magic, nsmagic;

			new_cap = kzalloc(size, GFP_ATOMIC);
			if (!new_cap) {
				kfree(tmpbuf);
				return -ENOMEM;
			}
			magic = VFS_CAP_REVISION_2;
			nsmagic = le32_to_cpu(nscap->magic_etc);
			if (nsmagic & VFS_CAP_FLAGS_EFFECTIVE)
				magic |= VFS_CAP_FLAGS_EFFECTIVE;
			memcpy(&new_cap->data, &nscap->data,
			       sizeof(__le32) * 2 * VFS_CAP_U32);
			new_cap->magic_etc = cpu_to_le32(magic);
			out_cap = new_cap;
			kfree(tmpbuf);
		} else {
			out_cap = tmpbuf;
		}
		*buffer = out_cap;
	} else {
		kfree(tmpbuf);
	}
	return size;
}
#endif

int cap_inode_getsecurity(const struct mnt_idmap *idmap,
			  struct inode *inode, const char *name,
			  void *_Unchecked *buffer, bool alloc)
{
#ifdef __SAFE_C__
	int size;
	kuid_t kroot;
	vfsuid_t vfsroot;
	uid_t root, mappedroot;
	void *_Unchecked __single __safec_nullable tmpbuf = NULL;
	bool has_v3 = false;
	struct dentry *dentry;
	struct user_namespace *fs_ns;

	if (strcmp(name, "capability") != 0)
		return -EOPNOTSUPP;

	dentry = d_find_any_alias(inode);
	if (!dentry)
		return -EINVAL;
	size = safec_vfs_getxattr_alloc_caps(idmap, dentry, &tmpbuf);
	dput(dentry);
	if (size < 0 || !tmpbuf) {
		__unsafe { kfree(tmpbuf); }
		return size;
	}

	fs_ns = __safec_inode_user_ns(inode);
	if (safec_parse_tmpbuf_caps(size, tmpbuf, &root, &has_v3) < 0) {
		__unsafe { kfree(tmpbuf); }
		return -EINVAL;
	}

	kroot = make_kuid(fs_ns, root);
	vfsroot = make_vfsuid(idmap, fs_ns, kroot);
	mappedroot = safec_from_kuid_current_ns(vfsuid_into_kuid(vfsroot));
	if (mappedroot != (uid_t)-1 && mappedroot != (uid_t)0)
		return safec_store_getsecurity_v3(buffer, tmpbuf, has_v3,
						  mappedroot, alloc);

	if (!vfsuid_root_in_currentns(vfsroot)) {
		__unsafe { kfree(tmpbuf); }
		return -EOVERFLOW;
	}

	return safec_store_getsecurity_v2(buffer, tmpbuf, has_v3, alloc);
#else
	int size;
	kuid_t kroot;
	vfsuid_t vfsroot;
	u32 nsmagic, magic;
	uid_t root, mappedroot;
	char *__single __safec_nullable tmpbuf = NULL;
	struct vfs_cap_data *cap;
	struct vfs_ns_cap_data *__safec_nullable nscap = NULL;
	struct dentry *dentry;
	struct user_namespace *fs_ns;

	if (strcmp(name, "capability") != 0)
		return -EOPNOTSUPP;

	dentry = d_find_any_alias(inode);
	if (!dentry)
		return -EINVAL;
	size = vfs_getxattr_alloc(idmap, dentry, XATTR_NAME_CAPS, &tmpbuf,
				  sizeof(struct vfs_ns_cap_data), GFP_NOFS);
	dput(dentry);
	/* gcc11 complains if we don't check for !tmpbuf */
	if (size < 0 || !tmpbuf)
		goto out_free;

	fs_ns = inode->i_sb->s_user_ns;
	__unsafe {
		cap = __unsafe_forge_single(struct vfs_cap_data *, tmpbuf);
	}
	if (is_v2header(size, cap)) {
		root = 0;
	} else if (is_v3header(size, cap)) {
		nscap = (struct vfs_ns_cap_data *) tmpbuf;
		root = le32_to_cpu(nscap->rootid);
	} else {
		size = -EINVAL;
		goto out_free;
	}

	kroot = make_kuid(fs_ns, root);

	/* If this is an idmapped mount shift the kuid. */
	vfsroot = make_vfsuid(idmap, fs_ns, kroot);

	/* If the root kuid maps to a valid uid in current ns, then return
	 * this as a nscap. */
	mappedroot = from_kuid(current_user_ns(), vfsuid_into_kuid(vfsroot));
	if (mappedroot != (uid_t)-1 && mappedroot != (uid_t)0) {
		size = sizeof(struct vfs_ns_cap_data);
		if (alloc) {
			struct vfs_ns_cap_data *out_nscap;

			if (!nscap) {
				struct vfs_ns_cap_data *new_nscap;

				/* v2 -> v3 conversion */
				new_nscap = kzalloc(size, GFP_ATOMIC);
				if (!new_nscap) {
					size = -ENOMEM;
					goto out_free;
				}
				nsmagic = VFS_CAP_REVISION_3;
				magic = le32_to_cpu(cap->magic_etc);
				if (magic & VFS_CAP_FLAGS_EFFECTIVE)
					nsmagic |= VFS_CAP_FLAGS_EFFECTIVE;
				memcpy(&new_nscap->data, &cap->data,
				       sizeof(__le32) * 2 * VFS_CAP_U32);
				new_nscap->magic_etc = cpu_to_le32(nsmagic);
				out_nscap = new_nscap;
			} else {
				/* use allocated v3 buffer */
				tmpbuf = NULL;
				out_nscap = nscap;
			}
			out_nscap->rootid = cpu_to_le32(mappedroot);
			*buffer = out_nscap;
		}
		goto out_free;
	}

	if (!vfsuid_root_in_currentns(vfsroot)) {
		size = -EOVERFLOW;
		goto out_free;
	}

	/* This comes from a parent namespace.  Return as a v2 capability */
	size = sizeof(struct vfs_cap_data);
	if (alloc) {
		struct vfs_cap_data *out_cap;

		if (nscap) {
			struct vfs_cap_data *new_cap;

			/* v3 -> v2 conversion */
			new_cap = kzalloc(size, GFP_ATOMIC);
			if (!new_cap) {
				size = -ENOMEM;
				goto out_free;
			}
			magic = VFS_CAP_REVISION_2;
			nsmagic = le32_to_cpu(nscap->magic_etc);
			if (nsmagic & VFS_CAP_FLAGS_EFFECTIVE)
				magic |= VFS_CAP_FLAGS_EFFECTIVE;
			memcpy(&new_cap->data, &nscap->data,
			       sizeof(__le32) * 2 * VFS_CAP_U32);
			new_cap->magic_etc = cpu_to_le32(magic);
			out_cap = new_cap;
		} else {
			/* use unconverted v2 */
			tmpbuf = NULL;
			out_cap = cap;
		}
		*buffer = out_cap;
	}
out_free:
	if (tmpbuf)
		kfree(tmpbuf);
	return size;
#endif
}

/**
 * rootid_from_xattr - translate root uid of vfs caps
 *
 * @value:	vfs caps value which may be modified by this function
 * @size:	size of @ivalue
 * @task_ns:	user namespace of the caller
 */
__unsafe static vfsuid_t rootid_from_xattr(const void *_Unchecked __single value,
					 size_t size,
					 struct user_namespace *task_ns)
{
	const struct vfs_ns_cap_data *__single nscap = value;
	uid_t rootid = 0;

	if (size == XATTR_CAPS_SZ_3)
		rootid = le32_to_cpu(nscap->rootid);

	return VFSUIDT_INIT(make_kuid(task_ns, rootid));
}

static bool validheader(size_t size, const struct vfs_cap_data *cap)
{
	return is_v2header(size, cap) || is_v3header(size, cap);
}

/**
 * cap_convert_nscap - check vfs caps
 *
 * @idmap:	idmap of the mount the inode was found from
 * @dentry:	used to retrieve inode to check permissions on
 * @ivalue:	vfs caps value which may be modified by this function
 * @size:	size of @ivalue
 *
 * User requested a write of security.capability.  If needed, update the
 * xattr to change from v2 to v3, or to fixup the v3 rootid.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then
 * take care to map the inode according to @idmap before checking
 * permissions. On non-idmapped mounts or if permission checking is to be
 * performed on the raw inode simply pass @nop_mnt_idmap.
 *
 * Return: On success, return the new size; on error, return < 0.
 */
#ifdef __SAFE_C__
__unsafe static bool
safec_valid_raw_header(size_t size, const void *_Unchecked __single raw)
{
	const struct vfs_cap_data *__single cap = raw;

	return validheader(size, cap);
}

__unsafe static vfsuid_t
safec_rootid_from_xattr_current(const void *_Unchecked __single raw,
				size_t size)
{
	return rootid_from_xattr(raw, size, current_user_ns());
}

__unsafe static __always_inline bool
safec_is_nop_mnt_idmap(const struct mnt_idmap *idmap)
{
	return idmap == &nop_mnt_idmap;
}

__unsafe static int
safec_alloc_store_nscap(const void *_Unchecked __safec_nullable *ivalue,
			const void *_Unchecked __single raw, uid_t nsrootid)
{
	const struct vfs_cap_data *__single cap = raw;
	size_t newsize = sizeof(struct vfs_ns_cap_data);
	struct vfs_ns_cap_data *nscap = kmalloc(newsize, GFP_ATOMIC);
	u32 magic, nsmagic;

	if (!nscap)
		return -ENOMEM;
	nscap->rootid = cpu_to_le32(nsrootid);
	nsmagic = VFS_CAP_REVISION_3;
	magic = le32_to_cpu(cap->magic_etc);
	if (magic & VFS_CAP_FLAGS_EFFECTIVE)
		nsmagic |= VFS_CAP_FLAGS_EFFECTIVE;
	nscap->magic_etc = cpu_to_le32(nsmagic);
	memcpy(&nscap->data, &cap->data, sizeof(__le32) * 2 * VFS_CAP_U32);
	*ivalue = nscap;
	return newsize;
}
#endif

int cap_convert_nscap(const struct mnt_idmap *idmap, struct dentry *dentry,
		      const void *_Unchecked __safec_nullable *ivalue,
		      size_t size)
{
#ifdef __SAFE_C__
	const void *_Unchecked __single __safec_nullable raw = *ivalue;
	struct inode *__safec_nullable inode = __safec_d_backing_inode(dentry);
	struct user_namespace *fs_ns;
	uid_t nsrootid;
	kuid_t rootid;
	vfsuid_t vfsrootid;

	if (!raw || !inode)
		return -EINVAL;
	fs_ns = __safec_inode_user_ns(inode);
	if (!safec_valid_raw_header(size, raw))
		return -EINVAL;
	if (!capable_wrt_inode_uidgid(idmap, inode, CAP_SETFCAP))
		return -EPERM;
	if (size == XATTR_CAPS_SZ_2 && safec_is_nop_mnt_idmap(idmap))
		if (ns_capable(fs_ns, CAP_SETFCAP))
			return size;

	vfsrootid = safec_rootid_from_xattr_current(raw, size);
	if (!vfsuid_valid(vfsrootid))
		return -EINVAL;

	rootid = from_vfsuid(idmap, fs_ns, vfsrootid);
	if (!uid_valid(rootid))
		return -EINVAL;

	nsrootid = from_kuid(fs_ns, rootid);
	if (nsrootid == -1)
		return -EINVAL;

	return safec_alloc_store_nscap(ivalue, raw, nsrootid);
#else
	struct vfs_ns_cap_data *nscap;
	uid_t nsrootid;
	const struct vfs_cap_data *cap = *ivalue;
	__u32 magic, nsmagic;
	struct inode *inode = d_backing_inode(dentry);
	struct user_namespace *task_ns = current_user_ns(),
		*fs_ns = inode->i_sb->s_user_ns;
	kuid_t rootid;
	vfsuid_t vfsrootid;
	size_t newsize;

	if (!*ivalue)
		return -EINVAL;
	if (!validheader(size, cap))
		return -EINVAL;
	if (!capable_wrt_inode_uidgid(idmap, inode, CAP_SETFCAP))
		return -EPERM;
	if (size == XATTR_CAPS_SZ_2 && (idmap == &nop_mnt_idmap))
		if (ns_capable(inode->i_sb->s_user_ns, CAP_SETFCAP))
			/* user is privileged, just write the v2 */
			return size;

	vfsrootid = rootid_from_xattr(*ivalue, size, task_ns);
	if (!vfsuid_valid(vfsrootid))
		return -EINVAL;

	rootid = from_vfsuid(idmap, fs_ns, vfsrootid);
	if (!uid_valid(rootid))
		return -EINVAL;

	nsrootid = from_kuid(fs_ns, rootid);
	if (nsrootid == -1)
		return -EINVAL;

	newsize = sizeof(struct vfs_ns_cap_data);
	nscap = kmalloc(newsize, GFP_ATOMIC);
	if (!nscap)
		return -ENOMEM;
	nscap->rootid = cpu_to_le32(nsrootid);
	nsmagic = VFS_CAP_REVISION_3;
	magic = le32_to_cpu(cap->magic_etc);
	if (magic & VFS_CAP_FLAGS_EFFECTIVE)
		nsmagic |= VFS_CAP_FLAGS_EFFECTIVE;
	nscap->magic_etc = cpu_to_le32(nsmagic);
	memcpy(&nscap->data, &cap->data, sizeof(__le32) * 2 * VFS_CAP_U32);

	*ivalue = nscap;
	return newsize;
#endif
}

/*
 * Calculate the new process capability sets from the capability sets attached
 * to a file.
 */
static inline int bprm_caps_from_vfs_caps(struct cpu_vfs_cap_data *caps,
					  struct linux_binprm *bprm,
					  bool *effective,
					  bool *has_fcap)
{
#ifdef __SAFE_C__
	struct cred *__safec_nullable new = __safec_bprm_cred(bprm);
#else
	struct cred *__safec_nullable new = bprm->cred;
#endif
	int ret = 0;

	if (unlikely(!new))
		return -EINVAL;

	if (caps->magic_etc & VFS_CAP_FLAGS_EFFECTIVE)
		*effective = true;

	if (caps->magic_etc & VFS_CAP_REVISION_MASK)
		*has_fcap = true;

	/*
	 * pP' = (X & fP) | (pI & fI)
	 * The addition of pA' is handled later.
	 */
	new->cap_permitted.val =
		(new->cap_bset.val & caps->permitted.val) |
		(new->cap_inheritable.val & caps->inheritable.val);

	if (caps->permitted.val & ~new->cap_permitted.val)
		/* insufficient to execute correctly */
		ret = -EPERM;

	/*
	 * For legacy apps, with no internal support for recognizing they
	 * do not have enough capabilities, we return an error if they are
	 * missing some "forced" (aka file-permitted) capabilities.
	 */
	return *effective ? ret : 0;
}

/**
 * get_vfs_caps_from_disk - retrieve vfs caps from disk
 *
 * @idmap:	idmap of the mount the inode was found from
 * @dentry:	dentry from which @inode is retrieved
 * @cpu_caps:	vfs capabilities
 *
 * Extract the on-exec-apply capability sets for an executable file.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then
 * take care to map the inode according to @idmap before checking
 * permissions. On non-idmapped mounts or if permission checking is to be
 * performed on the raw inode simply pass @nop_mnt_idmap.
 */
#ifdef __SAFE_C__
__unsafe static int safec_read_vfs_caps_xattr(const struct dentry *dentry,
					      const struct inode *inode,
					      struct vfs_ns_cap_data *data)
{
	return __vfs_getxattr((struct dentry *)dentry, (struct inode *)inode,
			      XATTR_NAME_CAPS, data, XATTR_CAPS_SZ);
}

__unsafe static struct vfs_cap_data *safec_nscap_as_cap(struct vfs_ns_cap_data *data)
{
	return (struct vfs_cap_data *)data;
}
#endif

int get_vfs_caps_from_disk(const struct mnt_idmap *idmap,
			   const struct dentry *dentry,
			   struct cpu_vfs_cap_data *cpu_caps)
{
#ifdef __SAFE_C__
	struct inode *inode = __safec_d_backing_inode(dentry);
#else
	struct inode *inode = d_backing_inode(dentry);
#endif
	__u32 magic_etc;
	int size;
	struct vfs_ns_cap_data data, *nscaps = &data;
#ifdef __SAFE_C__
	struct vfs_cap_data *caps = safec_nscap_as_cap(&data);
#else
	struct vfs_cap_data *caps = (struct vfs_cap_data *) &data;
#endif
	kuid_t rootkuid;
	vfsuid_t rootvfsuid;
	struct user_namespace *fs_ns;

	memset(cpu_caps, 0, sizeof(struct cpu_vfs_cap_data));

	if (!inode)
		return -ENODATA;

#ifdef __SAFE_C__
	fs_ns = __safec_inode_user_ns(inode);
	size = safec_read_vfs_caps_xattr(dentry, inode, &data);
#else
	fs_ns = inode->i_sb->s_user_ns;
	size = __vfs_getxattr((struct dentry *)dentry, inode,
			      XATTR_NAME_CAPS, &data, XATTR_CAPS_SZ);
#endif
	if (size == -ENODATA || size == -EOPNOTSUPP)
		/* no data, that's ok */
		return -ENODATA;

	if (size < 0)
		return size;

	if (size < sizeof(magic_etc))
		return -EINVAL;

	cpu_caps->magic_etc = magic_etc = le32_to_cpu(caps->magic_etc);

#ifdef __SAFE_C__
	rootkuid = safec_make_kuid(fs_ns, 0);
#else
	rootkuid = make_kuid(fs_ns, 0);
#endif
	switch (magic_etc & VFS_CAP_REVISION_MASK) {
	case VFS_CAP_REVISION_1:
		if (size != XATTR_CAPS_SZ_1)
			return -EINVAL;
		break;
	case VFS_CAP_REVISION_2:
		if (size != XATTR_CAPS_SZ_2)
			return -EINVAL;
		break;
	case VFS_CAP_REVISION_3:
		if (size != XATTR_CAPS_SZ_3)
			return -EINVAL;
#ifdef __SAFE_C__
		rootkuid = safec_make_kuid(fs_ns, le32_to_cpu(nscaps->rootid));
#else
		rootkuid = make_kuid(fs_ns, le32_to_cpu(nscaps->rootid));
#endif
		break;

	default:
		return -EINVAL;
	}

#ifdef __SAFE_C__
	rootvfsuid = safec_make_vfsuid(idmap, fs_ns, rootkuid);
#else
	rootvfsuid = make_vfsuid(idmap, fs_ns, rootkuid);
#endif
	if (!vfsuid_valid(rootvfsuid))
		return -ENODATA;

	/* Limit the caps to the mounter of the filesystem
	 * or the more limited uid specified in the xattr.
	 */
	if (!vfsuid_root_in_currentns(rootvfsuid))
		return -ENODATA;

	cpu_caps->permitted.val = le32_to_cpu(caps->data[0].permitted);
	cpu_caps->inheritable.val = le32_to_cpu(caps->data[0].inheritable);

	/*
	 * Rev1 had just a single 32-bit word, later expanded
	 * to a second one for the high bits
	 */
	if ((magic_etc & VFS_CAP_REVISION_MASK) != VFS_CAP_REVISION_1) {
		cpu_caps->permitted.val += (u64)le32_to_cpu(caps->data[1].permitted) << 32;
		cpu_caps->inheritable.val += (u64)le32_to_cpu(caps->data[1].inheritable) << 32;
	}

	cpu_caps->permitted.val &= CAP_VALID_MASK;
	cpu_caps->inheritable.val &= CAP_VALID_MASK;

	cpu_caps->rootid = vfsuid_into_kuid(rootvfsuid);

	return 0;
}

/*
 * Attempt to get the on-exec apply capability sets for an executable file from
 * its xattrs and, if present, apply them to the proposed credentials being
 * constructed by execve().
 */
#ifdef __SAFE_C__
__unsafe static struct dentry *__safec_nullable
safec_file_caps_dentry(const struct file *file)
{
	struct vfsmount *mnt = file->f_path.mnt;
	struct dentry *dentry = file->f_path.dentry;

	if (!mnt || !dentry)
		return NULL;
	if (!mnt_may_suid(mnt))
		return NULL;
	if (!current_in_userns(mnt->mnt_sb->s_user_ns))
		return NULL;
	return dentry;
}

__unsafe static __always_inline const struct mnt_idmap *
safec_file_mnt_idmap(const struct file *file)
{
	return file_mnt_idmap(file);
}
#endif

static int get_file_caps(struct linux_binprm *bprm, const struct file *file,
			 bool *effective, bool *has_fcap)
{
	int rc = 0;
#ifdef __SAFE_C__
	struct cred *__safec_nullable cred = __safec_bprm_cred(bprm);
	struct dentry *__safec_nullable dentry;
#else
	struct cred *__safec_nullable cred = bprm->cred;
	struct vfsmount *__safec_nullable mnt = file->f_path.mnt;
	struct dentry *__safec_nullable dentry = file->f_path.dentry;
#endif
	struct cpu_vfs_cap_data vcaps;

	if (unlikely(!cred))
		return -EINVAL;

	cap_clear(cred->cap_permitted);

	if (!file_caps_enabled)
		return 0;

#ifdef __SAFE_C__
	dentry = safec_file_caps_dentry(file);
	if (!dentry)
		return 0;
#else
	if (!mnt || !dentry)
		return 0;

	if (!mnt_may_suid(mnt))
		return 0;

	/*
	 * This check is redundant with mnt_may_suid() but is kept to make
	 * explicit that capability bits are limited to s_user_ns and its
	 * descendants.
	 */
	if (!current_in_userns(mnt->mnt_sb->s_user_ns))
		return 0;
#endif

#ifdef __SAFE_C__
	rc = get_vfs_caps_from_disk(safec_file_mnt_idmap(file),
				    dentry, &vcaps);
#else
	rc = get_vfs_caps_from_disk(file_mnt_idmap(file),
				    dentry, &vcaps);
#endif
	if (rc < 0) {
		if (rc == -EINVAL) {
#ifdef __SAFE_C__
			__unsafe {
				printk(KERN_NOTICE "Invalid argument reading file caps for %s\n",
				       bprm->filename);
			}
#else
			printk(KERN_NOTICE "Invalid argument reading file caps for %s\n",
					bprm->filename);
#endif
		} else if (rc == -ENODATA) {
			rc = 0;
		}
		goto out;
	}

	rc = bprm_caps_from_vfs_caps(&vcaps, bprm, effective, has_fcap);

out:
	if (rc) {
#ifdef __SAFE_C__
		cred = __safec_bprm_cred(bprm);
		if (unlikely(!cred))
			return -EINVAL;
#endif
		cap_clear(cred->cap_permitted);
	}

	return rc;
}

#ifdef __SAFE_C__
static inline bool root_privileged(void) { return !__safec_issecure(SECURE_NOROOT); }
#else
static inline bool root_privileged(void) { return !issecure(SECURE_NOROOT); }
#endif

static inline bool __is_real(kuid_t uid, struct cred *cred)
{ return uid_eq(cred->uid, uid); }

static inline bool __is_eff(kuid_t uid, struct cred *cred)
{ return uid_eq(cred->euid, uid); }

static inline bool __is_suid(kuid_t uid, struct cred *cred)
{ return !__is_real(uid, cred) && __is_eff(uid, cred); }

/*
 * handle_privileged_root - Handle case of privileged root
 * @bprm: The execution parameters, including the proposed creds
 * @has_fcap: Are any file capabilities set?
 * @effective: Do we have effective root privilege?
 * @root_uid: This namespace' root UID WRT initial USER namespace
 *
 * Handle the case where root is privileged and hasn't been neutered by
 * SECURE_NOROOT.  If file capabilities are set, they won't be combined with
 * set UID root and nothing is changed.  If we are root, cap_permitted is
 * updated.  If we have become set UID root, the effective bit is set.
 */
static void handle_privileged_root(struct linux_binprm *bprm, bool has_fcap,
				   bool *effective, kuid_t root_uid)
{
#ifdef __SAFE_C__
	const struct cred *old = __safec_current_cred();
	struct cred *__safec_nullable new = __safec_bprm_cred(bprm);
#else
	const struct cred *old = current_cred();
	struct cred *__safec_nullable new = bprm->cred;
#endif

	if (unlikely(!new))
		return;

	if (!root_privileged())
		return;
	/*
	 * If the legacy file capability is set, then don't set privs
	 * for a setuid root binary run by a non-root user.  Do set it
	 * for a root user just to cause least surprise to an admin.
	 */
	if (has_fcap && __is_suid(root_uid, new)) {
#ifdef __SAFE_C__
		safec_warn_setuid_and_fcaps_mixed(bprm);
#else
		warn_setuid_and_fcaps_mixed(bprm->filename);
#endif
		return;
	}
	/*
	 * To support inheritance of root-permissions and suid-root
	 * executables under compatibility mode, we override the
	 * capability sets for the file.
	 */
	if (__is_eff(root_uid, new) || __is_real(root_uid, new)) {
		/* pP' = (cap_bset & ~0) | (pI & ~0) */
		new->cap_permitted = cap_combine(old->cap_bset,
						 old->cap_inheritable);
	}
	/*
	 * If only the real uid is 0, we do not set the effective bit.
	 */
	if (__is_eff(root_uid, new))
		*effective = true;
}

#define __cap_gained(field, target, source) \
	!cap_issubset(target->cap_##field, source->cap_##field)
#define __cap_grew(target, source, cred) \
	!cap_issubset(cred->cap_##target, cred->cap_##source)
#define __cap_full(field, cred) \
	cap_issubset(CAP_FULL_SET, cred->cap_##field)

/*
 * 1) Audit candidate if current->cap_effective is set
 *
 * We do not bother to audit if 3 things are true:
 *   1) cap_effective has all caps
 *   2) we became root *OR* are were already root
 *   3) root is supposed to have all caps (SECURE_NOROOT)
 * Since this is just a normal root execing a process.
 *
 * Number 1 above might fail if you don't have a full bset, but I think
 * that is interesting information to audit.
 *
 * A number of other conditions require logging:
 * 2) something prevented setuid root getting all caps
 * 3) non-setuid root gets fcaps
 * 4) non-setuid root gets ambient
 */
static inline bool nonroot_raised_pE(struct cred *new, const struct cred *old,
				     kuid_t root, bool has_fcap)
{
	bool ret = false;

	if ((__cap_grew(effective, ambient, new) &&
	     !(__cap_full(effective, new) &&
	       (__is_eff(root, new) || __is_real(root, new)) &&
	       root_privileged())) ||
	    (root_privileged() &&
	     __is_suid(root, new) &&
	     !__cap_full(effective, new)) ||
	    (uid_eq(new->euid, old->euid) &&
	     ((has_fcap &&
	       __cap_gained(permitted, new, old)) ||
	      __cap_gained(ambient, new, old))))

		ret = true;

	return ret;
}

#ifdef __SAFE_C__
__unsafe static bool safec_ptracer_capable_cred(const struct cred *new)
{
	return ptracer_capable(current, new->user_ns);
}

static int safec_audit_log_bprm_fcaps(struct linux_binprm *bprm,
				      const struct cred *old)
{
	int ret;

	__unsafe { ret = audit_log_bprm_fcaps(bprm, bprm->cred, old); }
	return ret;
}
#endif

/**
 * cap_bprm_creds_from_file - Set up the proposed credentials for execve().
 * @bprm: The execution parameters, including the proposed creds
 * @file: The file to pull the credentials from
 *
 * Set up the proposed credentials for a new execution context being
 * constructed by execve().  The proposed creds in @bprm->cred is altered,
 * which won't take effect immediately.
 *
 * Return: 0 if successful, -ve on error.
 */
int cap_bprm_creds_from_file(struct linux_binprm *bprm, const struct file *file)
{
	/* Process setpcap binaries and capabilities for uid 0 */
#ifdef __SAFE_C__
	const struct cred *old = __safec_current_cred();
	struct cred *__safec_nullable new;
#else
	const struct cred *old = current_cred();
	struct cred *__safec_nullable new = bprm->cred;
#endif
	bool effective = false, has_fcap = false, id_changed;
	int ret;
	kuid_t root_uid;

#ifndef __SAFE_C__
	if (unlikely(!new))
		return -EINVAL;
#endif

#ifdef __SAFE_C__
	if (WARN_ON(!__safec_cap_ambient_ok(old)))
#else
	if (WARN_ON(!cap_ambient_invariant_ok(old)))
#endif
		return -EPERM;

	ret = get_file_caps(bprm, file, &effective, &has_fcap);
	if (ret < 0)
		return ret;

#ifdef __SAFE_C__
	new = __safec_bprm_cred(bprm);
	if (unlikely(!new))
		return -EINVAL;
	root_uid = safec_make_kuid(__safec_cred_user_ns(new), 0);
#else
	root_uid = make_kuid(new->user_ns, 0);
#endif

	handle_privileged_root(bprm, has_fcap, &effective, root_uid);

#ifdef __SAFE_C__
	new = __safec_bprm_cred(bprm);
	if (unlikely(!new))
		return -EINVAL;
#endif
	/* if we have fs caps, clear dangerous personality flags */
	if (__cap_gained(permitted, new, old))
		bprm->per_clear |= PER_CLEAR_ON_SETID;

	/* Don't let someone trace a set[ug]id/setpcap binary with the revised
	 * credentials unless they have the appropriate permit.
	 *
	 * In addition, if NO_NEW_PRIVS, then ensure we get no new privs.
	 */
	id_changed = !uid_eq(new->euid, old->euid) || !in_group_p(new->egid);

	if ((id_changed || __cap_gained(permitted, new, old)) &&
	    ((bprm->unsafe & ~LSM_UNSAFE_PTRACE) ||
#ifdef __SAFE_C__
	     !safec_ptracer_capable_cred(new))) {
		/* downgrade; they get no more than they had, and maybe less */
		if (!ns_capable(__safec_cred_user_ns(new), CAP_SETUID) ||
#else
	     !ptracer_capable(current, new->user_ns))) {
		/* downgrade; they get no more than they had, and maybe less */
		if (!ns_capable(new->user_ns, CAP_SETUID) ||
#endif
		    (bprm->unsafe & LSM_UNSAFE_NO_NEW_PRIVS)) {
			new->euid = new->uid;
			new->egid = new->gid;
		}
		new->cap_permitted = cap_intersect(new->cap_permitted,
						   old->cap_permitted);
	}

	new->suid = new->fsuid = new->euid;
	new->sgid = new->fsgid = new->egid;

	/* File caps or setid cancels ambient. */
	if (has_fcap || id_changed)
		cap_clear(new->cap_ambient);

	/*
	 * Now that we've computed pA', update pP' to give:
	 *   pP' = (X & fP) | (pI & fI) | pA'
	 */
	new->cap_permitted = cap_combine(new->cap_permitted, new->cap_ambient);

	/*
	 * Set pE' = (fE ? pP' : pA').  Because pA' is zero if fE is set,
	 * this is the same as pE' = (fE ? pP' : 0) | pA'.
	 */
	if (effective)
		new->cap_effective = new->cap_permitted;
	else
		new->cap_effective = new->cap_ambient;

#ifdef __SAFE_C__
	if (WARN_ON(!__safec_cap_ambient_ok(new)))
#else
	if (WARN_ON(!cap_ambient_invariant_ok(new)))
#endif
		return -EPERM;

	if (nonroot_raised_pE(new, old, root_uid, has_fcap)) {
#ifdef __SAFE_C__
		ret = safec_audit_log_bprm_fcaps(bprm, old);
		if (ret < 0)
			return ret;
		new = __safec_bprm_cred(bprm);
		if (unlikely(!new))
			return -EINVAL;
#else
		ret = audit_log_bprm_fcaps(bprm, new, old);
		if (ret < 0)
			return ret;
#endif
	}

	new->securebits &= ~issecure_mask(SECURE_KEEP_CAPS);

#ifdef __SAFE_C__
	if (WARN_ON(!__safec_cap_ambient_ok(new)))
#else
	if (WARN_ON(!cap_ambient_invariant_ok(new)))
#endif
		return -EPERM;

	/* Check for privilege-elevated exec. */
	if (id_changed ||
	    !uid_eq(new->euid, old->uid) ||
	    !gid_eq(new->egid, old->gid) ||
	    (!__is_real(root_uid, new) &&
	     (effective ||
	      __cap_grew(permitted, ambient, new))))
		bprm->secureexec = 1;

	return 0;
}

/**
 * cap_inode_setxattr - Determine whether an xattr may be altered
 * @dentry: The inode/dentry being altered
 * @name: The name of the xattr to be changed
 * @value: The value that the xattr will be changed to
 * @size: The size of value
 * @flags: The replacement flag
 *
 * Determine whether an xattr may be altered or set on an inode, returning 0 if
 * permission is granted, -ve if denied.
 *
 * This is used to make sure security xattrs don't get updated or set by those
 * who aren't privileged to do so.
 */
int cap_inode_setxattr(struct dentry *dentry, const char *name,
		       const void *value, size_t size, int flags)
{
#ifdef __SAFE_C__
	struct user_namespace *user_ns = __safec_dentry_user_ns(dentry);
#else
	struct user_namespace *user_ns = dentry->d_sb->s_user_ns;
#endif

	/* Ignore non-security xattrs */
	if (strncmp(name, XATTR_SECURITY_PREFIX,
			XATTR_SECURITY_PREFIX_LEN) != 0)
		return 0;

	/*
	 * For XATTR_NAME_CAPS the check will be done in
	 * cap_convert_nscap(), called by setxattr()
	 */
	if (strcmp(name, XATTR_NAME_CAPS) == 0)
		return 0;

	if (!ns_capable(user_ns, CAP_SYS_ADMIN))
		return -EPERM;
	return 0;
}

/**
 * cap_inode_removexattr - Determine whether an xattr may be removed
 *
 * @idmap:	idmap of the mount the inode was found from
 * @dentry:	The inode/dentry being altered
 * @name:	The name of the xattr to be changed
 *
 * Determine whether an xattr may be removed from an inode, returning 0 if
 * permission is granted, -ve if denied.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then
 * take care to map the inode according to @idmap before checking
 * permissions. On non-idmapped mounts or if permission checking is to be
 * performed on the raw inode simply pass @nop_mnt_idmap.
 *
 * This is used to make sure security xattrs don't get removed by those who
 * aren't privileged to remove them.
 */
int cap_inode_removexattr(const struct mnt_idmap *idmap,
			  struct dentry *dentry, const char *name)
{
#ifdef __SAFE_C__
	struct user_namespace *user_ns = __safec_dentry_user_ns(dentry);
#else
	struct user_namespace *user_ns = dentry->d_sb->s_user_ns;
#endif

	/* Ignore non-security xattrs */
	if (strncmp(name, XATTR_SECURITY_PREFIX,
			XATTR_SECURITY_PREFIX_LEN) != 0)
		return 0;

	if (strcmp(name, XATTR_NAME_CAPS) == 0) {
		/* security.capability gets namespaced */
#ifdef __SAFE_C__
		struct inode *inode = __safec_d_backing_inode(dentry);
#else
		struct inode *inode = d_backing_inode(dentry);
#endif
		if (!inode)
			return -EINVAL;
		if (!capable_wrt_inode_uidgid(idmap, inode, CAP_SETFCAP))
			return -EPERM;
		return 0;
	}

	if (!ns_capable(user_ns, CAP_SYS_ADMIN))
		return -EPERM;
	return 0;
}

/*
 * cap_emulate_setxuid() fixes the effective / permitted capabilities of
 * a process after a call to setuid, setreuid, or setresuid.
 *
 *  1) When set*uiding _from_ one of {r,e,s}uid == 0 _to_ all of
 *  {r,e,s}uid != 0, the permitted and effective capabilities are
 *  cleared.
 *
 *  2) When set*uiding _from_ euid == 0 _to_ euid != 0, the effective
 *  capabilities of the process are cleared.
 *
 *  3) When set*uiding _from_ euid != 0 _to_ euid == 0, the effective
 *  capabilities are set to the permitted capabilities.
 *
 *  fsuid is handled elsewhere. fsuid == 0 and {r,e,s}uid!= 0 should
 *  never happen.
 *
 *  -astor
 *
 * cevans - New behaviour, Oct '99
 * A process may, via prctl(), elect to keep its capabilities when it
 * calls setuid() and switches away from uid==0. Both permitted and
 * effective sets will be retained.
 * Without this change, it was impossible for a daemon to drop only some
 * of its privilege. The call to setuid(!=0) would drop all privileges!
 * Keeping uid 0 is not an option because uid 0 owns too many vital
 * files..
 * Thanks to Olaf Kirch and Peter Benie for spotting this.
 */
static inline void cap_emulate_setxuid(struct cred *new, const struct cred *old)
{
#ifdef __SAFE_C__
	kuid_t root_uid = safec_make_kuid(__safec_cred_user_ns(old), 0);
#else
	kuid_t root_uid = make_kuid(old->user_ns, 0);
#endif

	if ((uid_eq(old->uid, root_uid) ||
	     uid_eq(old->euid, root_uid) ||
	     uid_eq(old->suid, root_uid)) &&
	    (!uid_eq(new->uid, root_uid) &&
	     !uid_eq(new->euid, root_uid) &&
	     !uid_eq(new->suid, root_uid))) {
#ifdef __SAFE_C__
		if (!__safec_issecure(SECURE_KEEP_CAPS)) {
#else
		if (!issecure(SECURE_KEEP_CAPS)) {
#endif
			cap_clear(new->cap_permitted);
			cap_clear(new->cap_effective);
		}

		/*
		 * Pre-ambient programs expect setresuid to nonroot followed
		 * by exec to drop capabilities.  We should make sure that
		 * this remains the case.
		 */
		cap_clear(new->cap_ambient);
	}
	if (uid_eq(old->euid, root_uid) && !uid_eq(new->euid, root_uid))
		cap_clear(new->cap_effective);
	if (!uid_eq(old->euid, root_uid) && uid_eq(new->euid, root_uid))
		new->cap_effective = new->cap_permitted;
}

/**
 * cap_task_fix_setuid - Fix up the results of setuid() call
 * @new: The proposed credentials
 * @old: The current task's current credentials
 * @flags: Indications of what has changed
 *
 * Fix up the results of setuid() call before the credential changes are
 * actually applied.
 *
 * Return: 0 to grant the changes, -ve to deny them.
 */
int cap_task_fix_setuid(struct cred *new, const struct cred *old, int flags)
{
	switch (flags) {
	case LSM_SETID_RE:
	case LSM_SETID_ID:
	case LSM_SETID_RES:
		/* juggle the capabilities to follow [RES]UID changes unless
		 * otherwise suppressed */
#ifdef __SAFE_C__
		if (!__safec_issecure(SECURE_NO_SETUID_FIXUP))
#else
		if (!issecure(SECURE_NO_SETUID_FIXUP))
#endif
			cap_emulate_setxuid(new, old);
		break;

	case LSM_SETID_FS:
		/* juggle the capabilities to follow FSUID changes, unless
		 * otherwise suppressed
		 *
		 * FIXME - is fsuser used for all CAP_FS_MASK capabilities?
		 *          if not, we might be a bit too harsh here.
		 */
#ifdef __SAFE_C__
		if (!__safec_issecure(SECURE_NO_SETUID_FIXUP)) {
			kuid_t root_uid = safec_make_kuid(__safec_cred_user_ns(old), 0);
#else
		if (!issecure(SECURE_NO_SETUID_FIXUP)) {
			kuid_t root_uid = make_kuid(old->user_ns, 0);
#endif
			if (uid_eq(old->fsuid, root_uid) && !uid_eq(new->fsuid, root_uid))
				new->cap_effective =
					cap_drop_fs_set(new->cap_effective);

			if (!uid_eq(old->fsuid, root_uid) && uid_eq(new->fsuid, root_uid))
				new->cap_effective =
					cap_raise_fs_set(new->cap_effective,
							 new->cap_permitted);
		}
		break;

	default:
		return -EINVAL;
	}

	return 0;
}

/*
 * Rationale: code calling task_setscheduler, task_setioprio, and
 * task_setnice, assumes that
 *   . if capable(cap_sys_nice), then those actions should be allowed
 *   . if not capable(cap_sys_nice), but acting on your own processes,
 *   	then those actions should be allowed
 * This is insufficient now since you can call code without suid, but
 * yet with increased caps.
 * So we check for increased caps on the target process.
 */
static int cap_safe_nice(struct task_struct *p)
{
	int is_subset, ret = 0;

	rcu_read_lock();
#ifdef __SAFE_C__
	is_subset = cap_issubset(__safec_task_cred(p)->cap_permitted,
				 __safec_current_cred()->cap_permitted);
	if (!is_subset && !ns_capable(__safec_cred_user_ns(__safec_task_cred(p)), CAP_SYS_NICE))
		ret = -EPERM;
#else
	is_subset = cap_issubset(__task_cred(p)->cap_permitted,
				 current_cred()->cap_permitted);
	if (!is_subset && !ns_capable(__task_cred(p)->user_ns, CAP_SYS_NICE))
		ret = -EPERM;
#endif
	rcu_read_unlock();

	return ret;
}

/**
 * cap_task_setscheduler - Determine if scheduler policy change is permitted
 * @p: The task to affect
 *
 * Determine if the requested scheduler policy change is permitted for the
 * specified task.
 *
 * Return: 0 if permission is granted, -ve if denied.
 */
int cap_task_setscheduler(struct task_struct *p)
{
	return cap_safe_nice(p);
}

/**
 * cap_task_setioprio - Determine if I/O priority change is permitted
 * @p: The task to affect
 * @ioprio: The I/O priority to set
 *
 * Determine if the requested I/O priority change is permitted for the specified
 * task.
 *
 * Return: 0 if permission is granted, -ve if denied.
 */
int cap_task_setioprio(struct task_struct *p, int ioprio)
{
	return cap_safe_nice(p);
}

/**
 * cap_task_setnice - Determine if task priority change is permitted
 * @p: The task to affect
 * @nice: The nice value to set
 *
 * Determine if the requested task priority change is permitted for the
 * specified task.
 *
 * Return: 0 if permission is granted, -ve if denied.
 */
int cap_task_setnice(struct task_struct *p, int nice)
{
	return cap_safe_nice(p);
}

/*
 * Implement PR_CAPBSET_DROP.  Attempt to remove the specified capability from
 * the current task's bounding set.  Returns 0 on success, -ve on error.
 */
#ifdef __SAFE_C__
__unsafe static int safec_commit_cap_lower(unsigned long cap)
{
	struct cred *new = prepare_creds();

	if (!new)
		return -ENOMEM;
	cap_lower(new->cap_bset, cap);
	return commit_creds(new);
}

__unsafe static int safec_commit_securebits(unsigned long securebits)
{
	struct cred *new = prepare_creds();

	if (!new)
		return -ENOMEM;
	new->securebits = securebits;
	return commit_creds(new);
}

__unsafe static int safec_commit_keepcaps(bool enable)
{
	struct cred *new = prepare_creds();

	if (!new)
		return -ENOMEM;
	if (enable)
		new->securebits |= issecure_mask(SECURE_KEEP_CAPS);
	else
		new->securebits &= ~issecure_mask(SECURE_KEEP_CAPS);
	return commit_creds(new);
}

__unsafe static int safec_commit_ambient_clear(void)
{
	struct cred *new = prepare_creds();

	if (!new)
		return -ENOMEM;
	cap_clear(new->cap_ambient);
	return commit_creds(new);
}

__unsafe static int safec_commit_ambient_mod(unsigned long cap, bool raise)
{
	struct cred *new = prepare_creds();

	if (!new)
		return -ENOMEM;
	if (raise)
		cap_raise(new->cap_ambient, cap);
	else
		cap_lower(new->cap_ambient, cap);
	return commit_creds(new);
}
#endif

static int cap_prctl_drop(unsigned long cap)
{
#ifdef __SAFE_C__
	if (!safec_current_ns_capable(CAP_SETPCAP))
		return -EPERM;
	if (!cap_valid(cap))
		return -EINVAL;
	return safec_commit_cap_lower(cap);
#else
	struct cred *new;

	if (!ns_capable(current_user_ns(), CAP_SETPCAP))
		return -EPERM;
	if (!cap_valid(cap))
		return -EINVAL;

	new = prepare_creds();
	if (!new)
		return -ENOMEM;
	cap_lower(new->cap_bset, cap);
	return commit_creds(new);
#endif
}

/*
 * Doing anything with securebits requires privilege (go read about the
 * "sendmail capabilities bug"), except for unprivileged bits.  Indeed, the
 * SECURE_ALL_UNPRIVILEGED bits are not restrictions enforced by the kernel but
 * by user space on itself.  Only checking CAP_SETPCAP when it is needed keeps
 * LSMs from seeing (and logging) a capability check for unprivileged changes.
 */
static bool securebits_need_setpcap(unsigned long old, unsigned long new)
{
	const unsigned long unpriv_and_locks = SECURE_ALL_UNPRIVILEGED |
					       SECURE_ALL_UNPRIVILEGED << 1;
	const unsigned long changed = old ^ new;

	/* For legacy reasons, a non-change requires privilege. */
	if (!changed)
		return true;

	return changed & ~unpriv_and_locks;
}

/**
 * cap_task_prctl - Implement process control functions for this security module
 * @option: The process control function requested
 * @arg2: The argument data for this function
 * @arg3: The argument data for this function
 * @arg4: The argument data for this function
 * @arg5: The argument data for this function
 *
 * Allow process control functions (sys_prctl()) to alter capabilities; may
 * also deny access to other functions not otherwise implemented here.
 *
 * Return: 0 or +ve on success, -ENOSYS if this function is not implemented
 * here, other -ve on error.  If -ENOSYS is returned, sys_prctl() and other LSM
 * modules will consider performing the function.
 */
int cap_task_prctl(int option, unsigned long arg2, unsigned long arg3,
		   unsigned long arg4, unsigned long arg5)
{
#ifdef __SAFE_C__
	const struct cred *old = __safec_current_cred();
#else
	const struct cred *old = current_cred();
	struct cred *new;
#endif

	switch (option) {
	case PR_CAPBSET_READ:
		if (!cap_valid(arg2))
			return -EINVAL;
		return !!cap_raised(old->cap_bset, arg2);

	case PR_CAPBSET_DROP:
		return cap_prctl_drop(arg2);

	/*
	 * The next four prctl's remain to assist with transitioning a
	 * system from legacy UID=0 based privilege (when filesystem
	 * capabilities are not in use) to a system using filesystem
	 * capabilities only - as the POSIX.1e draft intended.
	 *
	 * Note:
	 *
	 *  PR_SET_SECUREBITS =
	 *      issecure_mask(SECURE_KEEP_CAPS_LOCKED)
	 *    | issecure_mask(SECURE_NOROOT)
	 *    | issecure_mask(SECURE_NOROOT_LOCKED)
	 *    | issecure_mask(SECURE_NO_SETUID_FIXUP)
	 *    | issecure_mask(SECURE_NO_SETUID_FIXUP_LOCKED)
	 *
	 * will ensure that the current process and all of its
	 * children will be locked into a pure
	 * capability-based-privilege environment.
	 */
	case PR_SET_SECUREBITS:
		if ((((old->securebits & SECURE_ALL_LOCKS) >> 1)
		     & (old->securebits ^ arg2))			/*[1]*/
		    || ((old->securebits & SECURE_ALL_LOCKS & ~arg2))	/*[2]*/
		    || (arg2 & ~(SECURE_ALL_LOCKS | SECURE_ALL_BITS))	/*[3]*/
			/*
			 * [1] no changing of bits that are locked
			 * [2] no unlocking of locks
			 * [3] no setting of unsupported bits
			 */
		    )
			/* cannot change a locked bit */
			return -EPERM;

#ifdef __SAFE_C__
		if (securebits_need_setpcap(old->securebits, arg2) &&
		    !safec_current_ns_capable(CAP_SETPCAP))
			return -EPERM;

		return safec_commit_securebits(arg2);
#else
		if (securebits_need_setpcap(old->securebits, arg2) &&
		    !ns_capable(current_user_ns(), CAP_SETPCAP))
			return -EPERM;

		new = prepare_creds();
		if (!new)
			return -ENOMEM;
		new->securebits = arg2;
		return commit_creds(new);
#endif

	case PR_GET_SECUREBITS:
		return old->securebits;

	case PR_GET_KEEPCAPS:
#ifdef __SAFE_C__
		return !!__safec_issecure(SECURE_KEEP_CAPS);
#else
		return !!issecure(SECURE_KEEP_CAPS);
#endif

	case PR_SET_KEEPCAPS:
		if (arg2 > 1) /* Note, we rely on arg2 being unsigned here */
			return -EINVAL;
#ifdef __SAFE_C__
		if (__safec_issecure(SECURE_KEEP_CAPS_LOCKED))
			return -EPERM;

		return safec_commit_keepcaps(arg2);
#else
		if (issecure(SECURE_KEEP_CAPS_LOCKED))
			return -EPERM;

		new = prepare_creds();
		if (!new)
			return -ENOMEM;
		if (arg2)
			new->securebits |= issecure_mask(SECURE_KEEP_CAPS);
		else
			new->securebits &= ~issecure_mask(SECURE_KEEP_CAPS);
		return commit_creds(new);
#endif

	case PR_CAP_AMBIENT:
		if (arg2 == PR_CAP_AMBIENT_CLEAR_ALL) {
			if (arg3 | arg4 | arg5)
				return -EINVAL;

#ifdef __SAFE_C__
			return safec_commit_ambient_clear();
#else
			new = prepare_creds();
			if (!new)
				return -ENOMEM;
			cap_clear(new->cap_ambient);
			return commit_creds(new);
#endif
		}

		if (((!cap_valid(arg3)) | arg4 | arg5))
			return -EINVAL;

		if (arg2 == PR_CAP_AMBIENT_IS_SET) {
#ifdef __SAFE_C__
			return !!cap_raised(__safec_current_cred()->cap_ambient, arg3);
#else
			return !!cap_raised(current_cred()->cap_ambient, arg3);
#endif
		} else if (arg2 != PR_CAP_AMBIENT_RAISE &&
			   arg2 != PR_CAP_AMBIENT_LOWER) {
			return -EINVAL;
		} else {
			if (arg2 == PR_CAP_AMBIENT_RAISE &&
#ifdef __SAFE_C__
			    (!cap_raised(__safec_current_cred()->cap_permitted, arg3) ||
			     !cap_raised(__safec_current_cred()->cap_inheritable,
					 arg3) ||
			     __safec_issecure(SECURE_NO_CAP_AMBIENT_RAISE)))
#else
			    (!cap_raised(current_cred()->cap_permitted, arg3) ||
			     !cap_raised(current_cred()->cap_inheritable,
					 arg3) ||
			     issecure(SECURE_NO_CAP_AMBIENT_RAISE)))
#endif
				return -EPERM;

#ifdef __SAFE_C__
			return safec_commit_ambient_mod(arg3,
							arg2 == PR_CAP_AMBIENT_RAISE);
#else
			new = prepare_creds();
			if (!new)
				return -ENOMEM;
			if (arg2 == PR_CAP_AMBIENT_RAISE)
				cap_raise(new->cap_ambient, arg3);
			else
				cap_lower(new->cap_ambient, arg3);
			return commit_creds(new);
#endif
		}

	default:
		/* No functionality available - continue with default */
		return -ENOSYS;
	}
}

/**
 * cap_vm_enough_memory - Determine whether a new virtual mapping is permitted
 * @mm: The VM space in which the new mapping is to be made
 * @pages: The size of the mapping
 *
 * Determine whether the allocation of a new virtual mapping by the current
 * task is permitted.
 *
 * Return: 0 if permission granted, negative error code if not.
 */
int cap_vm_enough_memory(struct mm_struct *__safec_nullable mm, long pages)
{
#ifdef __SAFE_C__
	return cap_capable(__safec_current_cred(), &init_user_ns, CAP_SYS_ADMIN,
			   CAP_OPT_NOAUDIT);
#else
	return cap_capable(current_cred(), &init_user_ns, CAP_SYS_ADMIN,
			   CAP_OPT_NOAUDIT);
#endif
}

/**
 * cap_mmap_addr - check if able to map given addr
 * @addr: address attempting to be mapped
 *
 * If the process is attempting to map memory below dac_mmap_min_addr they need
 * CAP_SYS_RAWIO.  The other parameters to this function are unused by the
 * capability security module.
 *
 * Return: 0 if this mapping should be allowed or -EPERM if not.
 */
int cap_mmap_addr(unsigned long addr)
{
	int ret = 0;

	if (addr < dac_mmap_min_addr) {
#ifdef __SAFE_C__
		ret = cap_capable(__safec_current_cred(), &init_user_ns, CAP_SYS_RAWIO,
				  CAP_OPT_NONE);
		/* set PF_SUPERPRIV if it turns out we allow the low mmap */
		if (ret == 0)
			__safec_set_current_flags(PF_SUPERPRIV);
#else
		ret = cap_capable(current_cred(), &init_user_ns, CAP_SYS_RAWIO,
				  CAP_OPT_NONE);
		/* set PF_SUPERPRIV if it turns out we allow the low mmap */
		if (ret == 0)
			current->flags |= PF_SUPERPRIV;
#endif
	}
	return ret;
}

#ifdef CONFIG_SECURITY

static const struct lsm_id capability_lsmid = {
	.name = "capability",
	.id = LSM_ID_CAPABILITY,
};

static struct security_hook_list capability_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(capable, cap_capable),
	LSM_HOOK_INIT(settime, cap_settime),
	LSM_HOOK_INIT(ptrace_access_check, cap_ptrace_access_check),
	LSM_HOOK_INIT(ptrace_traceme, cap_ptrace_traceme),
	LSM_HOOK_INIT(capget, cap_capget),
	LSM_HOOK_INIT(capset, cap_capset),
	LSM_HOOK_INIT(bprm_creds_from_file, cap_bprm_creds_from_file),
	LSM_HOOK_INIT(inode_need_killpriv, cap_inode_need_killpriv),
	LSM_HOOK_INIT(inode_killpriv, cap_inode_killpriv),
	LSM_HOOK_INIT(inode_getsecurity, cap_inode_getsecurity),
	LSM_HOOK_INIT(mmap_addr, cap_mmap_addr),
	LSM_HOOK_INIT(task_fix_setuid, cap_task_fix_setuid),
	LSM_HOOK_INIT(task_prctl, cap_task_prctl),
	LSM_HOOK_INIT(task_setscheduler, cap_task_setscheduler),
	LSM_HOOK_INIT(task_setioprio, cap_task_setioprio),
	LSM_HOOK_INIT(task_setnice, cap_task_setnice),
	LSM_HOOK_INIT(vm_enough_memory, cap_vm_enough_memory),
};

static int __init capability_init(void)
{
	security_add_hooks(capability_hooks, ARRAY_SIZE(capability_hooks),
			   &capability_lsmid);
	return 0;
}

DEFINE_LSM(capability) = {
	.id = &capability_lsmid,
	.order = LSM_ORDER_FIRST,
	.init = capability_init,
};

#endif /* CONFIG_SECURITY */

#ifdef CONFIG_SECURITY_COMMONCAP_KUNIT_TEST
#include "commoncap_test.c"
#endif

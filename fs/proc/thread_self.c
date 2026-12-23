// SPDX-License-Identifier: GPL-2.0
#include <linux/cache.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/pid_namespace.h>
#include "internal.h"

__unsafe static __always_inline struct pid_namespace *
proc_thread_self_pid_ns(const struct inode *inode)
{
	return proc_pid_ns(inode->i_sb);
}

__unsafe static __always_inline void
proc_thread_self_ids(struct pid_namespace *ns, pid_t *tgid, pid_t *pid)
{
	*tgid = task_tgid_nr_ns(current, ns);
	*pid = task_pid_nr_ns(current, ns);
}

__unsafe static __always_inline const char *
proc_thread_self_link_err(struct dentry *__safec_nullable anchor, int err)
{
	return __unsafe_forge_null_terminated(const char *, ERR_PTR(err));
}

__unsafe static __always_inline const char *
proc_thread_self_set_link(struct dentry *__safec_nullable anchor,
			  struct delayed_call *done, char *_Owned name,
			  pid_t tgid, pid_t pid)
{
	sprintf(name, "%u/task/%u", tgid, pid);
	set_delayed_call(done, kfree_link, name);
	return __unsafe_forge_null_terminated(const char *, name);
}

__unsafe static __always_inline struct dentry *__safec_nullable
proc_thread_self_sb_root(const struct super_block *s)
{
	return s->s_root;
}

__unsafe static __always_inline void
proc_thread_self_set_iops(struct inode *inode,
			  const struct inode_operations *iops)
{
	inode->i_op = iops;
}

/*
 * /proc/thread_self:
 */
static const char *proc_thread_self_get_link(struct dentry *dentry,
					     struct inode *inode,
					     struct delayed_call *done)
{
	struct pid_namespace *ns = proc_thread_self_pid_ns(inode);
	pid_t tgid, pid;
	char *_Owned __safec_nullable name;

	proc_thread_self_ids(ns, &tgid, &pid);
	if (!pid)
		return proc_thread_self_link_err(dentry, -ENOENT);
	name = kmalloc(10 + 6 + 10 + 1, dentry ? GFP_KERNEL : GFP_ATOMIC);
	if (!name)
		return proc_thread_self_link_err(dentry,
						 dentry ? -ENOMEM : -ECHILD);
	return proc_thread_self_set_link(dentry, done, name, tgid, pid);
}

static const struct inode_operations proc_thread_self_inode_operations = {
	.get_link	= proc_thread_self_get_link,
};

unsigned thread_self_inum __ro_after_init;

__unsafe static __always_inline int
__safec_setup_thread_self(struct dentry *thread_self)
{
	struct inode *inode = new_inode(thread_self->d_sb);

	if (!inode)
		return -ENOMEM;
	inode->i_ino = thread_self_inum;
	simple_inode_init_ts(inode);
	inode->i_mode = S_IFLNK | S_IRWXUGO;
	inode->i_uid = GLOBAL_ROOT_UID;
	inode->i_gid = GLOBAL_ROOT_GID;
	proc_thread_self_set_iops(inode,
				  &proc_thread_self_inode_operations);
	d_make_persistent(thread_self, inode);
	return 0;
}

int proc_setup_thread_self(struct super_block *s)
{
	struct dentry *__safec_nullable root = proc_thread_self_sb_root(s);
	struct dentry *thread_self;
	int ret = -ENOMEM;

	if (!root)
		return -EINVAL;
	thread_self = d_alloc_name(root, "thread-self");
	if (thread_self) {
		ret = __safec_setup_thread_self(thread_self);
		dput(thread_self);
	}

	if (ret)
		pr_err("proc_fill_super: can't allocate /proc/thread-self\n");
	return ret;
}

void __init proc_thread_self_init(void)
{
	proc_alloc_inum(&thread_self_inum);
}

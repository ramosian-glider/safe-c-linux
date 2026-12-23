// SPDX-License-Identifier: GPL-2.0
#include <linux/cache.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/pid_namespace.h>
#include "internal.h"

__unsafe static __always_inline struct pid_namespace *
proc_self_pid_ns(const struct inode *inode)
{
	return proc_pid_ns(inode->i_sb);
}

__unsafe static __always_inline pid_t
proc_self_tgid(struct pid_namespace *ns)
{
	return task_tgid_nr_ns(current, ns);
}

__unsafe static __always_inline const char *
proc_self_link_err(struct dentry *__safec_nullable anchor, int err)
{
	return __unsafe_forge_null_terminated(const char *, ERR_PTR(err));
}

__unsafe static __always_inline const char *
proc_self_set_link(struct dentry *__safec_nullable anchor,
		   struct delayed_call *done, char *_Owned name, pid_t tgid)
{
	sprintf(name, "%u", tgid);
	set_delayed_call(done, kfree_link, name);
	return __unsafe_forge_null_terminated(const char *, name);
}

__unsafe static __always_inline struct dentry *__safec_nullable
proc_self_sb_root(const struct super_block *s)
{
	return s->s_root;
}

__unsafe static __always_inline void
proc_self_set_iops(struct inode *inode,
		   const struct inode_operations *iops)
{
	inode->i_op = iops;
}

/*
 * /proc/self:
 */
static const char *proc_self_get_link(struct dentry *dentry,
				      struct inode *inode,
				      struct delayed_call *done)
{
	struct pid_namespace *ns = proc_self_pid_ns(inode);
	pid_t tgid = proc_self_tgid(ns);
	char *_Owned __safec_nullable name;

	if (!tgid)
		return proc_self_link_err(dentry, -ENOENT);
	/* max length of unsigned int in decimal + NULL term */
	name = kmalloc(10 + 1, dentry ? GFP_KERNEL : GFP_ATOMIC);
	if (!name)
		return proc_self_link_err(dentry, dentry ? -ENOMEM : -ECHILD);
	return proc_self_set_link(dentry, done, name, tgid);
}

static const struct inode_operations proc_self_inode_operations = {
	.get_link	= proc_self_get_link,
};

unsigned self_inum __ro_after_init;

__unsafe static __always_inline int __safec_setup_self(struct dentry *self)
{
	struct inode *inode = new_inode(self->d_sb);

	if (!inode)
		return -ENOMEM;
	inode->i_ino = self_inum;
	simple_inode_init_ts(inode);
	inode->i_mode = S_IFLNK | S_IRWXUGO;
	inode->i_uid = GLOBAL_ROOT_UID;
	inode->i_gid = GLOBAL_ROOT_GID;
	proc_self_set_iops(inode, &proc_self_inode_operations);
	d_make_persistent(self, inode);
	return 0;
}

int proc_setup_self(struct super_block *s)
{
	struct dentry *__safec_nullable root = proc_self_sb_root(s);
	struct dentry *self;
	int ret = -ENOMEM;

	if (!root)
		return -EINVAL;
	self = d_alloc_name(root, "self");
	if (self) {
		ret = __safec_setup_self(self);
		dput(self);
	}

	if (ret)
		pr_err("proc_fill_super: can't allocate /proc/self\n");

	return ret;
}

void __init proc_self_init(void)
{
	proc_alloc_inum(&self_inum);
}

// SPDX-License-Identifier: GPL-2.0
#include <linux/proc_fs.h>
#include <linux/nsproxy.h>
#include <linux/ptrace.h>
#include <linux/namei.h>
#include <linux/file.h>
#include <linux/utsname.h>
#include <linux/proc_ns.h>
#include <linux/ipc_namespace.h>
#include <linux/pid_namespace.h>
#include <linux/user_namespace.h>
#include "internal.h"


static const struct proc_ns_operations *const ns_entries[] = {
#ifdef CONFIG_NET_NS
	&netns_operations,
#endif
#ifdef CONFIG_UTS_NS
	&utsns_operations,
#endif
#ifdef CONFIG_IPC_NS
	&ipcns_operations,
#endif
#ifdef CONFIG_PID_NS
	&pidns_operations,
	&pidns_for_children_operations,
#endif
#ifdef CONFIG_USER_NS
	&userns_operations,
#endif
	&mntns_operations,
#ifdef CONFIG_CGROUPS
	&cgroupns_operations,
#endif
#ifdef CONFIG_TIME_NS
	&timens_operations,
	&timens_for_children_operations,
#endif
};

#ifdef __SAFE_C__
__unsafe static __always_inline const char *__null_terminated _Static
__pns_err_link(long err)
{
	return __unsafe_forge_null_terminated(const char *, ERR_PTR(err));
}

__unsafe static __always_inline int
__pns_readlink_copy(char __user *buffer, int buflen, char *__bidi_indexable name)
{
	return readlink_copy(buffer, buflen,
			     __unsafe_forge_null_terminated(const char *, name),
			     strlen(name));
}
#else
static __always_inline const char *__pns_err_link(long err)
{
	return ERR_PTR(err);
}

static __always_inline int
__pns_readlink_copy(char __user *buffer, int buflen, char *name)
{
	return readlink_copy(buffer, buflen, name, strlen(name));
}
#endif

__unsafe static __always_inline struct inode *
__pns_d_inode(struct dentry *dentry)
{
	return d_inode(dentry);
}

__unsafe static __always_inline const struct proc_ns_operations *_Static __safec_nullable
__pns_inode_ops(struct inode *inode)
{
	return PROC_I(inode)->ns_ops;
}

__unsafe static __always_inline struct task_struct *_Owned __safec_nullable
__pns_get_proc_task(struct inode *inode)
{
	return get_proc_task(inode);
}

__unsafe static __always_inline struct task_struct *_Owned __safec_nullable
__pns_file_task(struct file *file)
{
	return get_proc_task(file_inode(file));
}

__unsafe static __always_inline void
__pns_put_task_struct(struct task_struct *_Owned task)
{
	put_task_struct(task);
}

__unsafe static __always_inline const struct proc_ns_operations *
__pns_cast_ops(const void *ptr)
{
	return ptr;
}

__unsafe static __always_inline struct dentry *_Static
__pns_err_dentry(long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline void
__pns_setup_inode(struct inode *inode, const struct proc_ns_operations *ns_ops,
		  struct task_struct *task,
		  const struct inode_operations *link_i_op)
{
	struct proc_inode *ei = PROC_I(inode);

	inode->i_op = link_i_op;
	ei->ns_ops = ns_ops;
	pid_update_inode(task, inode);
}

__unsafe static __always_inline bool
__pns_dir_emit_dots(struct file *file, struct dir_context *ctx)
{
	return dir_emit_dots(file, ctx);
}

__unsafe static __always_inline const char *_Static
__pns_ops_name(const struct proc_ns_operations *ops)
{
	return ops->name;
}

__unsafe static __always_inline bool
__pns_name_matches(const struct dentry *dentry, const char *name,
		   unsigned int len)
{
#ifdef __SAFE_C__
	return !memcmp(__unsafe_forge_bidi_indexable(const void *,
						      dentry->d_name.name,
						      len),
		       __null_terminated_to_indexable(name),
		       len);
#else
	return !memcmp(dentry->d_name.name, name, len);
#endif
}

__unsafe static __always_inline struct dentry *
__pns_borrow_dentry(struct inode *anchor, struct dentry *ret)
{
	return ret;
}

static const char *proc_ns_get_link(struct dentry *dentry,
				    struct inode *inode,
				    struct delayed_call *done)
{
	const struct proc_ns_operations *_Static __safec_nullable ns_ops =
		__pns_inode_ops(inode);
	struct task_struct *_Owned __safec_nullable task;
	struct path ns_path;
	int error;

	if (!dentry)
		return __pns_err_link(-ECHILD);

	if (!ns_ops)
		return __pns_err_link(-EINVAL);

	task = __pns_get_proc_task(inode);
	if (!task)
		return __pns_err_link(-EACCES);

	__unsafe { error = down_read_killable(&task->signal->exec_update_lock); }
	if (error)
		goto out_put_task;

	error = -EACCES;
	if (!ptrace_may_access(task, PTRACE_MODE_READ_FSCREDS))
		goto out;

	error = ns_get_path(&ns_path, task, ns_ops);
	if (error)
		goto out;

	error = nd_jump_link(&ns_path);
out:
	__unsafe { up_read(&task->signal->exec_update_lock); }
out_put_task:
	__pns_put_task_struct(task);
	return __pns_err_link(error);
}

static int proc_ns_readlink(struct dentry *dentry, char __user *buffer, int buflen)
{
	struct inode *inode = __pns_d_inode(dentry);
	const struct proc_ns_operations *_Static __safec_nullable ns_ops =
		__pns_inode_ops(inode);
	struct task_struct *_Owned __safec_nullable task;
	char name[50];
	int res = -EACCES;

	if (!ns_ops)
		return -EINVAL;

	task = __pns_get_proc_task(inode);
	if (!task)
		return res;

	__unsafe { res = down_read_killable(&task->signal->exec_update_lock); }
	if (res)
		goto out_put_task;

	res = -EACCES;
	if (ptrace_may_access(task, PTRACE_MODE_READ_FSCREDS)) {
		res = ns_get_name(name, sizeof(name), task, ns_ops);
		if (res >= 0)
			res = __pns_readlink_copy(buffer, buflen, name);
	}
	__unsafe { up_read(&task->signal->exec_update_lock); }
out_put_task:
	__pns_put_task_struct(task);
	return res;
}

static const struct inode_operations proc_ns_link_inode_operations = {
	.readlink	= proc_ns_readlink,
	.get_link	= proc_ns_get_link,
	.setattr	= proc_nochmod_setattr,
};

static struct dentry *proc_ns_instantiate_ops(struct dentry *dentry,
	struct task_struct *task, const struct proc_ns_operations *ns_ops)
{
	struct inode *inode;

	__unsafe {
		inode = proc_pid_make_inode(dentry->d_sb, task,
					    S_IFLNK | S_IRWXUGO);
	}
	if (!inode)
		return __pns_err_dentry(-ENOENT);

	__pns_setup_inode(inode, ns_ops, task, &proc_ns_link_inode_operations);

	return d_splice_alias_ops(inode, dentry, &pid_dentry_operations);
}

static struct dentry *proc_ns_instantiate(struct dentry *dentry,
	struct task_struct *task, const void *ptr)
{
	return proc_ns_instantiate_ops(dentry, task, __pns_cast_ops(ptr));
}

__unsafe static __always_inline bool
__pns_fill_ns_cache(struct file *file, struct dir_context *ctx,
		    const char *name, struct task_struct *task,
		    const struct proc_ns_operations *ops)
{
	return proc_fill_cache(file, ctx, name, strlen(name),
			       proc_ns_instantiate, task, ops);
}

static int proc_ns_dir_readdir(struct file *file, struct dir_context *ctx)
{
	struct task_struct *_Owned __safec_nullable task = __pns_file_task(file);

	if (!task)
		return -ENOENT;

	if (!__pns_dir_emit_dots(file, ctx))
		goto out;
	for (size_t i = ctx->pos - 2; i < ARRAY_SIZE(ns_entries); i++) {
		const struct proc_ns_operations *ops = ns_entries[i];
		const char *name = __pns_ops_name(ops);

		if (!__pns_fill_ns_cache(file, ctx, name, task, ops))
			break;
		ctx->pos++;
	}
out:
	__pns_put_task_struct(task);
	return 0;
}

const struct file_operations proc_ns_dir_operations = {
	.read		= generic_read_dir,
	.iterate_shared	= proc_ns_dir_readdir,
	.llseek		= generic_file_llseek,
};

static struct dentry *proc_ns_dir_lookup(struct inode *dir,
				struct dentry *dentry, unsigned int flags)
{
	struct task_struct *_Owned __safec_nullable task =
		__pns_get_proc_task(dir);
	const struct proc_ns_operations *__safec_nullable match = NULL;
	unsigned int len;
	struct dentry *res;

	__unsafe { len = dentry->d_name.len; }

	if (!task)
		return __pns_borrow_dentry(dir, __pns_err_dentry(-ENOENT));

	for (size_t i = 0; i < ARRAY_SIZE(ns_entries); i++) {
		const struct proc_ns_operations *ops = ns_entries[i];
		const char *name = __pns_ops_name(ops);

		if (strlen(name) != len)
			continue;
		if (__pns_name_matches(dentry, name, len)) {
			match = ops;
			break;
		}
	}
	if (!match) {
		res = __pns_err_dentry(-ENOENT);
		goto out;
	}

	res = proc_ns_instantiate_ops(dentry, task, match);
out:
	__pns_put_task_struct(task);
	return __pns_borrow_dentry(dir, res);
}

const struct inode_operations proc_ns_dir_inode_operations = {
	.lookup		= proc_ns_dir_lookup,
	.getattr	= pid_getattr,
	.setattr	= proc_nochmod_setattr,
};

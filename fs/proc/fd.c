// SPDX-License-Identifier: GPL-2.0
#include <linux/sched/signal.h>
#include <linux/errno.h>
#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/fdtable.h>
#include <linux/namei.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/bitmap.h>
#include <linux/security.h>
#include <linux/file.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/filelock.h>

#include <linux/proc_fs.h>

#include "../mount.h"
#include "internal.h"
#include "fd.h"

__unsafe static __always_inline struct inode *
proc_fd_seq_inode(struct seq_file *m)
{
	return m->private;
}

__unsafe static __always_inline struct inode *
proc_fd_d_inode(const struct dentry *dentry)
{
	return d_inode(dentry);
}

__unsafe static __always_inline struct inode *
proc_fd_file_inode(const struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline struct task_struct *_Owned __safec_nullable
proc_fd_get_task(struct inode *inode)
{
	return get_proc_task(inode);
}

__unsafe static __always_inline void
proc_fd_put_task(struct task_struct *_Owned task)
{
	put_task_struct(task);
}

__unsafe static __always_inline int
proc_fd_single_open(struct file *file, int (*show)(struct seq_file *, void *),
		    struct inode *inode)
{
	return single_open(file, show, inode);
}

__unsafe static __always_inline void
proc_fd_seq_show_info(struct seq_file *m, loff_t pos, int f_flags,
		      int mnt_id, unsigned long ino)
{
	seq_printf(m, "pos:\t%lli\nflags:\t0%o\nmnt_id:\t%i\nino:\t%llu\n",
		   (long long)pos, f_flags, mnt_id, (unsigned long long)ino);
}

__unsafe static __always_inline bool
proc_fd_seq_overflowed(struct seq_file *m)
{
	return seq_has_overflowed(m);
}

__unsafe static __always_inline void
proc_fd_show_fdinfo(struct seq_file *m, struct file *file)
{
	if (file->f_op->show_fdinfo)
		file->f_op->show_fdinfo(m, file);
}

__unsafe static __always_inline struct dentry *_Static
proc_fd_err_dentry(long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline const struct fd_data *
proc_fd_data(const void *ptr)
{
	return ptr;
}

__unsafe static __always_inline struct file *__safec_nullable
proc_fd_grab_file(struct files_struct *files, unsigned int fd, int *f_flags)
{
	struct file *__safec_nullable file;

	spin_lock(&files->file_lock);
	file = files_lookup_fd_locked(files, fd);
	if (file) {
		*f_flags = file->f_flags;
		if (close_on_exec(fd, files))
			*f_flags |= O_CLOEXEC;
		get_file(file);
	}
	spin_unlock(&files->file_lock);
	return file;
}

__unsafe static __always_inline void
proc_fd_set_link_inode(struct inode *inode, unsigned int fd,
		       const struct inode_operations *iop,
		       int (*get_link)(struct dentry *, struct path *,
				       struct task_struct *))
{
	struct proc_inode *ei = PROC_I(inode);

	inode->i_op = iop;
	ei->fd = fd;
	ei->op.proc_get_link = get_link;
}

__unsafe static __always_inline void
proc_fdinfo_set_inode(struct inode *inode, unsigned int fd,
		      const struct inode_operations *iop,
		      const struct file_operations *fop)
{
	inode->i_op = iop;
	PROC_I(inode)->fd = fd;
	inode->i_fop = fop;
}

__unsafe static __always_inline struct dentry *
proc_fd_lookup_common(struct inode *dir, struct dentry *dentry,
		      instantiate_t instantiate)
{
	struct task_struct *task = get_proc_task(dir);
	unsigned int fd = name_to_int(&dentry->d_name);
	fmode_t mode;
	struct dentry *__single result = ERR_PTR(-ENOENT);

	if (!task)
		goto out_no_task;
	if (fd == ~0U)
		goto out;
	{
		struct file *file = fget_task(task, fd);

		if (!file)
			goto out;
		mode = file->f_mode;
		fput(file);
	}

	{
		struct {
			fmode_t mode;
			unsigned int fd;
		} data = { .mode = mode, .fd = fd };

		result = instantiate(dentry, task, &data);
	}
out:
	put_task_struct(task);
out_no_task:
	return result;
}

__unsafe static __always_inline bool
proc_fd_emit_cache(struct file *file, struct dir_context *ctx,
		   const char *_Noescape name, unsigned int len,
		   instantiate_t instantiate, struct task_struct *p,
		   const void *data)
{
	return proc_fill_cache(file, ctx,
			       __unsafe_forge_null_terminated(const char *, name),
			       len, instantiate, p, data);
}

__unsafe static __always_inline int
proc_fd_count_open_fds(struct inode *inode, loff_t *count)
{
	struct task_struct *p = get_proc_task(inode);
	struct fdtable *fdt;

	if (!p)
		return -ENOENT;

	task_lock(p);
	if (p->files) {
		rcu_read_lock();

		fdt = files_fdtable(p->files);
		*count = bitmap_weight(
			__unsafe_forge_bidi_indexable(
				const unsigned long *, fdt->open_fds,
				BITS_TO_LONGS(fdt->max_fds) *
				sizeof(unsigned long)),
			fdt->max_fds);

		rcu_read_unlock();
	}
	task_unlock(p);

	put_task_struct(p);

	return 0;
}

__unsafe static __always_inline int
proc_fd_generic_perm(struct inode *inode, int mask)
{
	return generic_permission(&nop_mnt_idmap, inode, mask);
}

__unsafe static __always_inline struct dentry *__safec_nullable
proc_fd_path_dentry(const struct path *path)
{
	return path->dentry;
}

__unsafe static __always_inline void
proc_fd_fillattr(u32 request_mask, const struct inode *inode, struct kstat *stat)
{
	generic_fillattr(&nop_mnt_idmap, request_mask, (struct inode *)inode, stat);
}

static __always_inline struct inode *__safec_nullable
proc_fd_make_inode(struct dentry *dentry, struct task_struct *task, umode_t mode)
{
	__unsafe { return proc_pid_make_inode(dentry->d_sb, task, mode); }
}

__unsafe static __always_inline bool
proc_fd_dir_emit_dots(struct file *file, struct dir_context *ctx)
{
	return dir_emit_dots(file, ctx);
}

__unsafe static __always_inline bool
proc_fd_same_tg(struct inode *inode)
{
	struct task_struct *__safec_nullable p;
	bool same = false;

	rcu_read_lock();
	p = pid_task(proc_pid(inode), PIDTYPE_PID);
	if (p && same_thread_group(p, current))
		same = true;
	rcu_read_unlock();
	return same;
}

__unsafe static __always_inline struct vfsmount *__safec_nullable
proc_fd_file_mnt(const struct file *file)
{
	return file->f_path.mnt;
}

__unsafe static __always_inline int
proc_fd_mnt_id(struct vfsmount *mnt)
{
	return real_mount(mnt)->mnt_id;
}

__unsafe static __always_inline struct dentry *
proc_fd_splice_unmountable(struct inode *inode, struct dentry *dentry,
			   const struct dentry_operations *d_ops)
{
	return proc_splice_unmountable(inode, dentry, d_ops);
}

static int seq_show(struct seq_file *m, void *v)
{
	struct files_struct *files = NULL;
	int f_flags = 0, ret = -ENOENT;
	struct file *file = NULL;
	struct task_struct *_Owned __safec_nullable task;
	struct vfsmount *__safec_nullable mnt;
	struct inode *inode = proc_fd_seq_inode(m);

	task = proc_fd_get_task(inode);
	if (!task)
		return -ENOENT;

	task_lock(task);
	__unsafe { files = task->files; }
	if (files) {
		file = proc_fd_grab_file(files, proc_fd(inode), &f_flags);
		if (file)
			ret = 0;
	}
	task_unlock(task);
	proc_fd_put_task(task);

	if (ret || !file)
		return ret;

	mnt = proc_fd_file_mnt(file);
	if (!mnt) {
		ret = -ENOENT;
		goto out;
	}

	proc_fd_seq_show_info(m, file->f_pos, f_flags, proc_fd_mnt_id(mnt),
			      proc_fd_file_inode(file)->i_ino);

	/* show_fd_locks() never dereferences files, so a stale value is safe */
	show_fd_locks(m, file, files);
	if (proc_fd_seq_overflowed(m))
		goto out;

	proc_fd_show_fdinfo(m, file);

out:
	fput(file);
	return ret;
}

static int seq_fdinfo_open(struct inode *inode, struct file *file)
{
	return proc_fd_single_open(file, seq_show, inode);
}

/*
 * Shared /proc/pid/fdinfo and /proc/pid/fdinfo/fd permission helper to ensure
 * that the current task has PTRACE_MODE_READ in addition to the normal
 * POSIX-like checks.
 */
static int proc_fdinfo_permission(const struct mnt_idmap *idmap, struct inode *inode,
				  int mask)
{
	bool allowed = false;
	struct task_struct *_Owned __safec_nullable task = proc_fd_get_task(inode);

	if (!task)
		return -ESRCH;

	allowed = ptrace_may_access(task, PTRACE_MODE_READ_FSCREDS);
	proc_fd_put_task(task);

	if (!allowed)
		return -EACCES;

	return generic_permission(idmap, inode, mask);
}

static const struct inode_operations proc_fdinfo_file_inode_operations = {
	.permission	= proc_fdinfo_permission,
	.setattr	= proc_nochmod_setattr,
};

static const struct file_operations proc_fdinfo_file_operations = {
	.open		= seq_fdinfo_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static bool tid_fd_mode(struct task_struct *task, unsigned fd, fmode_t *mode)
{
	struct file *file;

	file = fget_task(task, fd);
	if (file) {
		*mode = file->f_mode;
		fput(file);
	}
	return !!file;
}

static void tid_fd_update_inode(struct task_struct *task, struct inode *inode,
				fmode_t f_mode)
{
	task_dump_owner(task, 0, &inode->i_uid, &inode->i_gid);

	if (S_ISLNK(inode->i_mode)) {
		unsigned i_mode = S_IFLNK;
		if (f_mode & FMODE_READ)
			i_mode |= S_IRUSR | S_IXUSR;
		if (f_mode & FMODE_WRITE)
			i_mode |= S_IWUSR | S_IXUSR;
		inode->i_mode = i_mode;
	}
	security_task_to_inode(task, inode);
}

static int tid_fd_revalidate(struct inode *dir, const struct qstr *name,
			     struct dentry *dentry, unsigned int flags)
{
	struct task_struct *_Owned __safec_nullable task;
	struct inode *inode;
	unsigned int fd;

	if (flags & LOOKUP_RCU)
		return -ECHILD;

	inode = proc_fd_d_inode(dentry);
	task = proc_fd_get_task(inode);
	fd = proc_fd(inode);

	if (task) {
		fmode_t f_mode;
		if (tid_fd_mode(task, fd, &f_mode)) {
			tid_fd_update_inode(task, inode, f_mode);
			proc_fd_put_task(task);
			return 1;
		}
		proc_fd_put_task(task);
	}
	return 0;
}

static const struct dentry_operations tid_fd_dentry_operations = {
	.d_revalidate	= tid_fd_revalidate,
	.d_delete	= pid_delete_dentry,
};

static int proc_fd_link(struct dentry *dentry, struct path *path,
			struct task_struct *task)
{
	int ret = -ENOENT;
	unsigned int fd = proc_fd(proc_fd_d_inode(dentry));
	struct file *fd_file;

	fd_file = fget_task(task, fd);
	if (fd_file) {
		*path = fd_file->f_path;
		path_get(&fd_file->f_path);
		ret = 0;
		fput(fd_file);
	}

	return ret;
}

struct fd_data {
	fmode_t mode;
	unsigned fd;
};

__unsafe static __always_inline struct dentry *
proc_fd_instantiate_finish(struct dentry *dentry, struct task_struct *task,
			   const struct fd_data *data)
{
	struct inode *__safec_nullable inode;

	inode = proc_fd_make_inode(dentry, task, S_IFLNK);
	if (!inode)
		return proc_fd_err_dentry(-ENOENT);

	inode->i_size = 64;

	proc_fd_set_link_inode(inode, data->fd, &proc_pid_link_inode_operations,
			       proc_fd_link);
	tid_fd_update_inode(task, inode, data->mode);

	return proc_fd_splice_unmountable(inode, dentry,
					  &tid_fd_dentry_operations);
}

__unsafe static __always_inline struct dentry *
proc_fdinfo_instantiate_finish(struct dentry *dentry, struct task_struct *task,
			       const struct fd_data *data)
{
	struct inode *__safec_nullable inode;

	inode = proc_fd_make_inode(dentry, task, S_IFREG | S_IRUGO);
	if (!inode)
		return proc_fd_err_dentry(-ENOENT);

	proc_fdinfo_set_inode(inode, data->fd,
			      &proc_fdinfo_file_inode_operations,
			      &proc_fdinfo_file_operations);
	tid_fd_update_inode(task, inode, 0);

	return proc_fd_splice_unmountable(inode, dentry,
					  &tid_fd_dentry_operations);
}

static struct dentry *proc_fd_instantiate(struct dentry *dentry,
	struct task_struct *task, const void *ptr)
{
	return proc_fd_instantiate_finish(dentry, task, proc_fd_data(ptr));
}

static struct dentry *proc_lookupfd_common(struct inode *dir,
					   struct dentry *dentry,
					   instantiate_t instantiate)
{
	return proc_fd_lookup_common(dir, dentry, instantiate);
}

static int proc_readfd_common(struct file *file, struct dir_context *ctx,
			      instantiate_t instantiate)
{
	struct task_struct *p = proc_fd_get_task(proc_fd_file_inode(file));
	unsigned int fd;

	if (!p)
		return -ENOENT;

	if (!proc_fd_dir_emit_dots(file, ctx))
		goto out;

	for (fd = ctx->pos - 2;; fd++) {
		struct file *f;
		struct fd_data data;
		char name[10 + 1];
		unsigned int len;

		f = fget_task_next(p, &fd);
		ctx->pos = fd + 2LL;
		if (!f)
			break;
		data.mode = f->f_mode;
		fput(f);
		data.fd = fd;

		len = snprintf(name, sizeof(name), "%u", fd);
		if (!proc_fd_emit_cache(file, ctx, name, len, instantiate, p,
					&data))
			break;
		cond_resched();
	}
out:
	proc_fd_put_task(p);
	return 0;
}

__unsafe static __always_inline int
proc_readfd_count_const(const struct inode *inode, loff_t *count)
{
	return proc_fd_count_open_fds((struct inode *)inode, count);
}

static int proc_readfd_count(struct inode *inode, loff_t *count)
{
	return proc_fd_count_open_fds(inode, count);
}

static int proc_fd_iterate(struct file *file, struct dir_context *ctx)
{
	return proc_readfd_common(file, ctx, proc_fd_instantiate);
}

const struct file_operations proc_fd_operations = {
	.read		= generic_read_dir,
	.iterate_shared	= proc_fd_iterate,
	.llseek		= generic_file_llseek,
};

static struct dentry *proc_lookupfd(struct inode *dir, struct dentry *dentry,
				    unsigned int flags)
{
	return proc_lookupfd_common(dir, dentry, proc_fd_instantiate);
}

/*
 * /proc/pid/fd needs a special permission handler so that a process can still
 * access /proc/self/fd after it has executed a setuid().
 */
int proc_fd_permission(const struct mnt_idmap *idmap,
		       struct inode *inode, int mask)
{
	struct task_struct *p __maybe_unused;
	int rv;

	rv = proc_fd_generic_perm(inode, mask);
	if (rv == 0)
		return rv;

	if (proc_fd_same_tg(inode))
		rv = 0;

	return rv;
}

static int proc_fd_getattr(const struct mnt_idmap *idmap,
			const struct path *path, struct kstat *stat,
			u32 request_mask, unsigned int query_flags)
{
	struct dentry *__safec_nullable dentry = proc_fd_path_dentry(path);
	struct inode *inode;

	if (!dentry)
		return -ENOENT;
	inode = proc_fd_d_inode(dentry);

	proc_fd_fillattr(request_mask, inode, stat);
	return proc_readfd_count_const(inode, &stat->size);
}

const struct inode_operations proc_fd_inode_operations = {
	.lookup		= proc_lookupfd,
	.permission	= proc_fd_permission,
	.getattr	= proc_fd_getattr,
	.setattr	= proc_nochmod_setattr,
};

static struct dentry *proc_fdinfo_instantiate(struct dentry *dentry,
	struct task_struct *task, const void *ptr)
{
	return proc_fdinfo_instantiate_finish(dentry, task, proc_fd_data(ptr));
}

static struct dentry *
proc_lookupfdinfo(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
	return proc_lookupfd_common(dir, dentry, proc_fdinfo_instantiate);
}

static int proc_fdinfo_iterate(struct file *file, struct dir_context *ctx)
{
	return proc_readfd_common(file, ctx,
				  proc_fdinfo_instantiate);
}

const struct inode_operations proc_fdinfo_inode_operations = {
	.lookup		= proc_lookupfdinfo,
	.permission	= proc_fdinfo_permission,
	.setattr	= proc_nochmod_setattr,
};

const struct file_operations proc_fdinfo_operations = {
	.read		= generic_read_dir,
	.iterate_shared	= proc_fdinfo_iterate,
	.llseek		= generic_file_llseek,
};

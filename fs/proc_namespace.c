// SPDX-License-Identifier: GPL-2.0
/*
 * fs/proc_namespace.c - handling of /proc/<pid>/{mounts,mountinfo,mountstats}
 *
 * In fact, that's a piece of procfs; it's *almost* isolated from
 * the rest of fs/proc, but has rather close relationships with
 * fs/namespace.c, thus here instead of fs/proc
 *
 */
#include <linux/mnt_namespace.h>
#include <linux/nsproxy.h>
#include <linux/security.h>
#include <linux/fs_struct.h>
#include <linux/sched/task.h>

#include "proc/internal.h" /* only for get_proc_task() in ->open() */

#include "pnode.h"
#include "internal.h"

__unsafe static __always_inline struct seq_file *
proc_ns_file_seq(const struct file *file)
{
	return file->private_data;
}

__unsafe static __always_inline struct proc_mounts *
proc_ns_seq_priv(const struct seq_file *m)
{
	return m->private;
}

__unsafe static __always_inline __poll_t
proc_ns_mounts_poll_step(struct file *file, poll_table *wait)
{
	struct seq_file *__single m = file->private_data;
	struct proc_mounts *__single p = m->private;
	struct mnt_namespace *ns = p->ns;
	__poll_t res = EPOLLIN | EPOLLRDNORM;
	int event;

	poll_wait(file, &ns->poll, wait);

	event = READ_ONCE(ns->event);
	if (m->poll_event != event) {
		m->poll_event = event;
		res |= EPOLLERR | EPOLLPRI;
	}

	return res;
}

static __poll_t mounts_poll(struct file *file, poll_table *wait)
{
	return proc_ns_mounts_poll_step(file, wait);
}

struct proc_fs_opts {
	int flag;
	const char *_Static __safec_nullable str;
};

static int show_sb_opts(struct seq_file *m, struct super_block *sb)
{
	static const struct proc_fs_opts fs_opts[] = {
		{ SB_SYNCHRONOUS, ",sync" },
		{ SB_DIRSYNC, ",dirsync" },
		{ SB_MANDLOCK, ",mand" },
		{ SB_LAZYTIME, ",lazytime" },
		{ 0, NULL }
	};
	const struct proc_fs_opts *fs_infop;

	for (fs_infop = fs_opts; fs_infop->flag; fs_infop++) {
		const char *_Static __safec_nullable str = fs_infop->str;

		if ((sb->s_flags & fs_infop->flag) && str)
			seq_puts(m, str);
	}

	return security_sb_show_options(m, sb);
}

static void show_vfsmnt_opts(struct seq_file *m, struct vfsmount *mnt)
{
	static const struct proc_fs_opts mnt_opts[] = {
		{ MNT_NOSUID, ",nosuid" },
		{ MNT_NODEV, ",nodev" },
		{ MNT_NOEXEC, ",noexec" },
		{ MNT_NOATIME, ",noatime" },
		{ MNT_NODIRATIME, ",nodiratime" },
		{ MNT_RELATIME, ",relatime" },
		{ MNT_NOSYMFOLLOW, ",nosymfollow" },
		{ 0, NULL }
	};
	const struct proc_fs_opts *fs_infop;

	for (fs_infop = mnt_opts; fs_infop->flag; fs_infop++) {
		const char *_Static __safec_nullable str = fs_infop->str;

		if ((mnt->mnt_flags & fs_infop->flag) && str)
			seq_puts(m, str);
	}

	if (is_idmapped_mnt(mnt))
		seq_puts(m, ",idmapped");
}

static inline void mangle(struct seq_file *m, const char *s)
{
	seq_escape(m, s, " \t\n\\#");
}

__unsafe static __always_inline const char *
proc_ns_sb_type_name(const struct super_block *sb)
{
	return sb->s_type->name;
}

__unsafe static __always_inline const char *__safec_nullable
proc_ns_sb_subtype(const struct super_block *sb)
{
	return sb->s_subtype;
}

__unsafe static __always_inline struct mount *
proc_ns_real_mount(struct vfsmount *mnt)
{
	return real_mount(mnt);
}

__unsafe static __always_inline struct dentry *
proc_ns_mnt_root(const struct vfsmount *mnt)
{
	return mnt->mnt_root;
}

__unsafe static __always_inline struct super_block *
proc_ns_mnt_sb(const struct vfsmount *mnt)
{
	return mnt->mnt_sb;
}

static __always_inline struct super_block *
proc_ns_dentry_sb(const struct dentry *dentry)
{
	__unsafe { return dentry->d_sb; }
}

__unsafe static __always_inline int
proc_ns_show_devname(struct seq_file *m, struct mount *r)
{
	struct dentry *dentry = r->mnt.mnt_root;
	struct super_block *sb = dentry->d_sb;

	if (sb->s_op->show_devname)
		return sb->s_op->show_devname(m, dentry);
	mangle(m, r->mnt_devname);
	return 0;
}

__unsafe static __always_inline int
proc_ns_seq_path_root(struct seq_file *m, struct vfsmount *mnt)
{
	struct proc_mounts *__single p = m->private;
	struct path mnt_path = { .dentry = mnt->mnt_root, .mnt = mnt };

	return seq_path_root(m, &mnt_path, &p->root, " \t\n\\");
}

__unsafe static __always_inline int
proc_ns_show_options(struct seq_file *m, struct super_block *sb,
		     struct dentry *dentry)
{
	if (sb->s_op->show_options)
		return sb->s_op->show_options(m, dentry);
	return 0;
}

__unsafe static __always_inline int
proc_ns_show_stats(struct seq_file *m, struct super_block *sb,
		   struct dentry *dentry)
{
	if (sb->s_op->show_stats) {
		seq_putc(m, ' ');
		return sb->s_op->show_stats(m, dentry);
	}
	return 0;
}

__unsafe static __always_inline void
proc_ns_print_mountinfo_ids(struct seq_file *m, struct mount *r)
{
	struct super_block *sb = r->mnt.mnt_sb;

	seq_printf(m, "%i %i %u:%u ", r->mnt_id, r->mnt_parent->mnt_id,
		   MAJOR(sb->s_dev), MINOR(sb->s_dev));
}

__unsafe static __always_inline void
proc_ns_print_shared_master(struct seq_file *m, struct mount *r)
{
	struct proc_mounts *__single p = m->private;
	struct mount *__safec_nullable mnt_master;

	if (IS_MNT_SHARED(r))
		seq_printf(m, " shared:%i", r->mnt_group_id);
	mnt_master = r->mnt_master;
	if (mnt_master) {
		int master = mnt_master->mnt_group_id;
		int dom = get_dominating_id(r, &p->root);

		seq_printf(m, " master:%i", master);
		if (dom && dom != master)
			seq_printf(m, " propagate_from:%i", dom);
	}
}

__unsafe static __always_inline struct task_struct *__safec_nullable
proc_ns_get_proc_task(const struct inode *inode)
{
	return get_proc_task(inode);
}

struct proc_ns_grab_result {
	struct mnt_namespace *_Unchecked __safec_nullable ns;
	struct path root;
};

__unsafe static __always_inline int
proc_ns_grab_task_ns_root(struct task_struct *task,
			  struct proc_ns_grab_result *res)
{
	struct nsproxy *__safec_nullable nsp;
	struct mnt_namespace *__safec_nullable ns;

	task_lock(task);
	nsp = task->nsproxy;
	if (!nsp || !nsp->mnt_ns) {
		task_unlock(task);
		put_task_struct(task);
		return -EINVAL;
	}
	ns = nsp->mnt_ns;
	get_mnt_ns(ns);
	if (!task->real_fs) {
		task_unlock(task);
		put_task_struct(task);
		put_mnt_ns(ns);
		return -ENOENT;
	}
	get_fs_root(task->real_fs, &res->root);
	task_unlock(task);
	put_task_struct(task);
	res->ns = ns;
	return 0;
}

static __always_inline void
proc_ns_release_grab(struct proc_ns_grab_result *res)
{
	path_put(&res->root);
	__unsafe { put_mnt_ns(res->ns); }
}

__unsafe static __always_inline void
proc_ns_attach_mounts(struct file *file, const struct proc_ns_grab_result *res,
		      int (*show)(struct seq_file *, struct vfsmount *))
{
	struct seq_file *__single m = file->private_data;
	struct proc_mounts *__single p = m->private;

	m->poll_event = res->ns->event;
	p->ns = res->ns;
	p->root = res->root;
	p->show = show;
}

static __always_inline void
proc_ns_release_mounts(struct proc_mounts *p)
{
	path_put(&p->root);
	__unsafe { put_mnt_ns(p->ns); }
}

static void show_type(struct seq_file *m, struct super_block *sb)
{
	const char *__safec_nullable subtype = proc_ns_sb_subtype(sb);

	mangle(m, proc_ns_sb_type_name(sb));
	if (subtype) {
		seq_putc(m, '.');
		mangle(m, subtype);
	}
}

__unsafe static __always_inline int
proc_ns_show_options_mnt(struct seq_file *m, struct vfsmount *mnt)
{
	struct dentry *dentry = proc_ns_mnt_root(mnt);

	return proc_ns_show_options(m, proc_ns_dentry_sb(dentry), dentry);
}

__unsafe static __always_inline int
proc_ns_show_stats_mnt(struct seq_file *m, struct vfsmount *mnt)
{
	struct dentry *dentry = proc_ns_mnt_root(mnt);

	return proc_ns_show_stats(m, proc_ns_dentry_sb(dentry), dentry);
}

static int show_vfsmnt(struct seq_file *m, struct vfsmount *mnt)
{
	struct mount *r = proc_ns_real_mount(mnt);
	struct dentry *dentry = proc_ns_mnt_root(mnt);
	struct super_block *sb = proc_ns_dentry_sb(dentry);
	int err;

	err = proc_ns_show_devname(m, proc_ns_real_mount(mnt));
	if (err)
		goto out;
	seq_putc(m, ' ');
	/* mountpoints outside of chroot jail will give SEQ_SKIP on this */
	err = proc_ns_seq_path_root(m, mnt);
	if (err)
		goto out;
	seq_putc(m, ' ');
	show_type(m, proc_ns_dentry_sb(proc_ns_mnt_root(mnt)));
	seq_puts(m, __mnt_is_readonly(mnt) ? " ro" : " rw");
	err = show_sb_opts(m, proc_ns_dentry_sb(proc_ns_mnt_root(mnt)));
	if (err)
		goto out;
	show_vfsmnt_opts(m, mnt);
	err = proc_ns_show_options_mnt(m, mnt);
	seq_puts(m, " 0 0\n");
out:
	return err;
}

static int show_mountinfo(struct seq_file *m, struct vfsmount *mnt)
{
	struct mount *r = proc_ns_real_mount(mnt);
	struct dentry *dentry = proc_ns_mnt_root(mnt);
	struct super_block *sb = proc_ns_mnt_sb(mnt);
	int err;

	proc_ns_print_mountinfo_ids(m, r);
	err = show_path(m, proc_ns_mnt_root(mnt));
	if (err)
		goto out;
	seq_putc(m, ' ');

	/* mountpoints outside of chroot jail will give SEQ_SKIP on this */
	err = proc_ns_seq_path_root(m, mnt);
	if (err)
		goto out;

	seq_puts(m, mnt->mnt_flags & MNT_READONLY ? " ro" : " rw");
	show_vfsmnt_opts(m, mnt);

	/* Tagged fields ("foo:X" or "bar") */
	proc_ns_print_shared_master(m, proc_ns_real_mount(mnt));
	if (IS_MNT_UNBINDABLE(proc_ns_real_mount(mnt)))
		seq_puts(m, " unbindable");

	/* Filesystem specific data */
	seq_puts(m, " - ");
	show_type(m, proc_ns_dentry_sb(proc_ns_mnt_root(mnt)));
	seq_putc(m, ' ');
	err = proc_ns_show_devname(m, proc_ns_real_mount(mnt));
	if (err)
		goto out;
	seq_puts(m, sb_rdonly(proc_ns_dentry_sb(proc_ns_mnt_root(mnt))) ? " ro" : " rw");
	err = show_sb_opts(m, proc_ns_dentry_sb(proc_ns_mnt_root(mnt)));
	if (err)
		goto out;
	err = proc_ns_show_options_mnt(m, mnt);
	seq_putc(m, '\n');
out:
	return err;
}

static int show_vfsstat(struct seq_file *m, struct vfsmount *mnt)
{
	struct mount *r = proc_ns_real_mount(mnt);
	struct dentry *dentry = proc_ns_mnt_root(mnt);
	struct super_block *sb = proc_ns_dentry_sb(dentry);
	int err;

	/* device */
	seq_puts(m, "device ");
	err = proc_ns_show_devname(m, proc_ns_real_mount(mnt));
	if (err)
		goto out;

	/* mount point */
	seq_puts(m, " mounted on ");
	/* mountpoints outside of chroot jail will give SEQ_SKIP on this */
	err = proc_ns_seq_path_root(m, mnt);
	if (err)
		goto out;
	seq_putc(m, ' ');

	/* file system type */
	seq_puts(m, "with fstype ");
	show_type(m, proc_ns_dentry_sb(proc_ns_mnt_root(mnt)));

	/* optional statistics */
	err = proc_ns_show_stats_mnt(m, mnt);

	seq_putc(m, '\n');
out:
	return err;
}

static int mounts_open_common(struct inode *inode, struct file *file,
			      int (*show)(struct seq_file *, struct vfsmount *))
{
	struct task_struct *__safec_nullable task = proc_ns_get_proc_task(inode);
	struct proc_ns_grab_result res = {};
	int ret;

	if (!task)
		return -EINVAL;

	ret = proc_ns_grab_task_ns_root(task, &res);
	if (ret)
		return ret;

	ret = seq_open_private(file, &mounts_op, sizeof(struct proc_mounts));
	if (ret) {
		proc_ns_release_grab(&res);
		return ret;
	}

	proc_ns_attach_mounts(file, &res, show);
	return 0;
}

static int mounts_release(struct inode *inode, struct file *file)
{
	struct seq_file *m = proc_ns_file_seq(file);
	struct proc_mounts *p = proc_ns_seq_priv(m);

	proc_ns_release_mounts(p);
	return seq_release_private(inode, file);
}

static int mounts_open(struct inode *inode, struct file *file)
{
	return mounts_open_common(inode, file, show_vfsmnt);
}

static int mountinfo_open(struct inode *inode, struct file *file)
{
	return mounts_open_common(inode, file, show_mountinfo);
}

static int mountstats_open(struct inode *inode, struct file *file)
{
	return mounts_open_common(inode, file, show_vfsstat);
}

const struct file_operations proc_mounts_operations = {
	.open		= mounts_open,
	.read_iter	= seq_read_iter,
	.splice_read	= copy_splice_read,
	.llseek		= seq_lseek,
	.release	= mounts_release,
	.poll		= mounts_poll,
};

const struct file_operations proc_mountinfo_operations = {
	.open		= mountinfo_open,
	.read_iter	= seq_read_iter,
	.splice_read	= copy_splice_read,
	.llseek		= seq_lseek,
	.release	= mounts_release,
	.poll		= mounts_poll,
};

const struct file_operations proc_mountstats_operations = {
	.open		= mountstats_open,
	.read_iter	= seq_read_iter,
	.splice_read	= copy_splice_read,
	.llseek		= seq_lseek,
	.release	= mounts_release,
};

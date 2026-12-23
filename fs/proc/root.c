// SPDX-License-Identifier: GPL-2.0
/*
 *  linux/fs/proc/root.c
 *
 *  Copyright (C) 1991, 1992 Linus Torvalds
 *
 *  proc root directory handling functions
 */
#include <linux/errno.h>
#include <linux/time.h>
#include <linux/proc_fs.h>
#include <linux/stat.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/sched/stat.h>
#include <linux/module.h>
#include <linux/bitops.h>
#include <linux/user_namespace.h>
#include <linux/fs_context.h>
#include <linux/mount.h>
#include <linux/pid_namespace.h>
#include <linux/fs_parser.h>
#include <linux/cred.h>
#include <linux/magic.h>
#include <linux/slab.h>

#include "internal.h"

struct proc_fs_context {
	struct pid_namespace	*_Unchecked pid_ns;
	unsigned int		mask;
	enum proc_hidepid	hidepid;
	int			gid;
	enum proc_pidonly	pidonly;
};

__unsafe static __always_inline struct proc_fs_context *__safec_nullable
proc_fc_ctx(const struct fs_context *fc)
{
	return fc->fs_private;
}

static __always_inline struct super_block *__safec_nullable
proc_fc_root_sb(const struct fs_context *fc)
{
	__unsafe {
		struct dentry *__safec_nullable root = fc->root;

		return root ? root->d_sb : NULL;
	}
}

__unsafe static __always_inline void
proc_fc_set_ctx(struct fs_context *fc, struct proc_fs_context *_Owned ctx)
{
	fc->fs_private = ctx;
}

__unsafe static __always_inline void
proc_sb_set_fs_info(struct super_block *s, struct proc_fs_info *_Owned fs_info)
{
	s->s_fs_info = fs_info;
	s->s_op = &proc_sops;
	s->s_shrink->seeks = 0;
}

__unsafe static __always_inline int
proc_sb_make_root(struct inode *root_inode)
{
	struct super_block *s = root_inode->i_sb;

	s->s_root = d_make_root(root_inode);
	return s->s_root ? 0 : -ENOMEM;
}

__unsafe static __always_inline struct proc_fs_info *_Owned __safec_nullable
proc_alloc_fs_info(struct fs_context *fc)
{
	struct proc_fs_info *_Owned __safec_nullable fs_info;

	fs_info = kzalloc_obj(struct proc_fs_info);
	if (fs_info) {
		struct proc_fs_context *__single __safec_nullable ctx = fc->fs_private;

		if (ctx)
			fs_info->pid_ns = get_pid_ns(ctx->pid_ns);
		fs_info->mounter_cred = get_cred(fc->cred);
	}
	return fs_info;
}

__unsafe static __always_inline struct proc_fs_context *_Owned __safec_nullable
proc_alloc_fs_context(void)
{
	return kzalloc_obj(struct proc_fs_context);
}

__unsafe static __always_inline struct dentry *__safec_nullable
proc_path_dentry(const struct path *path)
{
	return path->dentry;
}

__unsafe static __always_inline void
proc_generic_fillattr(u32 request_mask, const struct dentry *dentry, struct kstat *stat)
{
	generic_fillattr(&nop_mnt_idmap, request_mask, d_inode(dentry), stat);
}

__unsafe static __always_inline struct inode *__safec_nullable
__safec_proc_get_root_inode(struct super_block *s)
{
	return proc_get_inode(s, &proc_root);
}

__unsafe static __always_inline int
proc_errorf_msg(struct fs_context *fc, const char *msg)
{
	errorfc(fc, "%s", msg);
	return -EOPNOTSUPP;
}

static int proc_apply_options(struct proc_fs_info *fs_info,
			      struct fs_context *fc,
			      struct user_namespace *user_ns);

__unsafe static __always_inline int
proc_apply_options_cur(struct proc_fs_info *fs_info, struct fs_context *fc)
{
	return proc_apply_options(fs_info, fc, current_user_ns());
}

__unsafe static __always_inline void proc_pde_get_root(void)
{
	pde_get(&proc_root);
}

__unsafe static __always_inline int
proc_reconfigure_apply(struct fs_context *fc)
{
	struct super_block *__safec_nullable sb = proc_fc_root_sb(fc);

	if (!sb)
		return -EINVAL;

	sync_filesystem(sb);

	return proc_apply_options(proc_sb_info(sb), fc, current_user_ns());
}

__unsafe static __always_inline void
proc_free_fs_info_rcu(struct proc_fs_info *_Owned fs_info)
{
	put_pid_ns(fs_info->pid_ns);
	put_cred(fs_info->mounter_cred);
	kfree_rcu(fs_info, rcu);
}

__unsafe static __always_inline void
proc_sb_free_fs_info_rcu(struct proc_fs_info *fs_info)
{
	put_pid_ns(fs_info->pid_ns);
	put_cred(fs_info->mounter_cred);
	kfree_rcu(fs_info, rcu);
}

__unsafe static __always_inline void
proc_free_fs_ctx(struct proc_fs_context *_Owned ctx)
{
	put_pid_ns(ctx->pid_ns);
	kfree(ctx);
}

__unsafe static __always_inline struct proc_fs_context *_Owned __single __safec_nullable
proc_fc_take_ctx(struct fs_context *fc)
{
	struct proc_fs_context *_Owned __single __safec_nullable ctx = fc->fs_private;

	fc->fs_private = NULL;
	return ctx;
}

static __always_inline void
proc_copy_ctx_pid_ns(struct proc_fs_info *fs_info, struct proc_fs_context *ctx)
{
	__unsafe {
		put_pid_ns(fs_info->pid_ns);
		fs_info->pid_ns = get_pid_ns(ctx->pid_ns);
	}
}

static __always_inline void
proc_set_ctx_pid_ns(struct proc_fs_context *ctx, struct fs_context *fc,
		    struct pid_namespace *ns)
{
	__unsafe {
		put_pid_ns(ctx->pid_ns);
		ctx->pid_ns = get_pid_ns(ns);
		put_user_ns(fc->user_ns);
		fc->user_ns = get_user_ns(ctx->pid_ns->user_ns);
	}
}

__unsafe static __always_inline void
proc_init_ctx_pid_ns(struct proc_fs_context *ctx, struct fs_context *fc)
{
	ctx->pid_ns = get_pid_ns(task_active_pid_ns(current));
	put_user_ns(fc->user_ns);
	fc->user_ns = get_user_ns(ctx->pid_ns->user_ns);
}

static inline int valid_hidepid(unsigned int value)
{
	return (value == HIDEPID_OFF ||
		value == HIDEPID_NO_ACCESS ||
		value == HIDEPID_INVISIBLE ||
		value == HIDEPID_NOT_PTRACEABLE);
}

__unsafe static int proc_parse_hidepid_param_val(struct fs_context *fc,
						const struct fs_parameter *param,
						int base)
{
	struct proc_fs_context *__safec_nullable ctx = proc_fc_ctx(fc);
	const char *__null_terminated str;
	struct fs_parse_result result;

	if (!ctx || param->type != fs_value_is_string)
		return invalf(fc, "proc: unexpected type of hidepid value\n");

	str = __unsafe_forge_null_terminated(const char *, param->string);
	if (!kstrtouint(str, base, &result.uint_32)) {
		if (!valid_hidepid(result.uint_32))
			return invalf(fc, "proc: unknown value of hidepid - %s\n", str);
		ctx->hidepid = result.uint_32;
		return 0;
	}
	if (!strcmp(str, "off"))
		ctx->hidepid = HIDEPID_OFF;
	else if (!strcmp(str, "noaccess"))
		ctx->hidepid = HIDEPID_NO_ACCESS;
	else if (!strcmp(str, "invisible"))
		ctx->hidepid = HIDEPID_INVISIBLE;
	else if (!strcmp(str, "ptraceable"))
		ctx->hidepid = HIDEPID_NOT_PTRACEABLE;
	else
		return invalf(fc, "proc: unknown value of hidepid - %s\n", str);

	return 0;
}

__unsafe static int proc_parse_subset_param_val(struct fs_context *fc,
					       char *value)
{
	struct proc_fs_context *__safec_nullable ctx = proc_fc_ctx(fc);
	char *__null_terminated val = __unsafe_forge_null_terminated(char *, value);

	if (!ctx)
		return -EINVAL;

	while (val) {
		char *__null_terminated ptr = strchr(val, ',');
		char *__null_terminated __safec_nullable next = NULL;

		if (ptr != NULL) {
			if (*ptr != '\0')
				next = ptr + 1;
			*ptr = '\0';
		}

		if (*val != '\0') {
			if (!strcmp(val, "pid"))
				ctx->pidonly = PROC_PIDONLY_ON;
			else
				return invalf(fc, "proc: unsupported subset option - %s\n", val);
		}
		val = next;
	}
	return 0;
}

enum proc_param {
	Opt_gid,
	Opt_hidepid,
	Opt_subset,
	Opt_pidns,
};

static const struct fs_parameter_spec proc_fs_parameters[] = {
	fsparam_u32("gid",		Opt_gid),
	fsparam_string("hidepid",	Opt_hidepid),
	fsparam_string("subset",	Opt_subset),
	fsparam_file_or_string("pidns",	Opt_pidns),
	{}
};

__unsafe static int proc_parse_subset_param(struct fs_context *fc,
					   const struct fs_parameter *param)
{
	return proc_parse_subset_param_val(fc, param->string);
}

static int proc_parse_hidepid_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct fs_parameter_spec hidepid_u32_spec = fsparam_u32("hidepid", Opt_hidepid);
	int base = (unsigned long)hidepid_u32_spec.data;

	return proc_parse_hidepid_param_val(fc, param, base);
}

#ifdef CONFIG_PID_NS
static int proc_parse_pidns_param(struct fs_context *fc,
				  struct fs_parameter *param,
				  struct fs_parse_result *result)
{
#ifdef __SAFE_C__
	struct proc_fs_context *__single ctx;
	struct pid_namespace *target, *active = task_active_pid_ns(current);

	__unsafe { ctx = fc->fs_private; }
#else
	struct proc_fs_context *ctx = fc->fs_private;
	struct pid_namespace *target, *active = task_active_pid_ns(current);
#endif
	struct ns_common *ns;
	struct file *ns_filp __free(fput) = NULL;

	switch (param->type) {
	case fs_value_is_file:
		/* came through fsconfig, steal the file reference */
		ns_filp = no_free_ptr(param->file);
		break;
	case fs_value_is_string:
		ns_filp = filp_open(param->string, O_RDONLY, 0);
		break;
	default:
		WARN_ON_ONCE(true);
		break;
	}
	if (!ns_filp)
		ns_filp = ERR_PTR(-EBADF);
	if (IS_ERR(ns_filp)) {
		errorfc(fc, "could not get file from pidns argument");
		return PTR_ERR(ns_filp);
	}

	if (!proc_ns_file(ns_filp))
		return invalfc(fc, "pidns argument is not an nsfs file");
	ns = get_proc_ns(file_inode(ns_filp));
	if (ns->ns_type != CLONE_NEWPID)
		return invalfc(fc, "pidns argument is not a pidns file");
	target = container_of(ns, struct pid_namespace, ns);

	/*
	 * pidns= is shorthand for joining the pidns to get a fsopen fd, so the
	 * permission model should be the same as pidns_install().
	 */
	if (!ns_capable(target->user_ns, CAP_SYS_ADMIN)) {
		errorfc(fc, "insufficient permissions to set pidns");
		return -EPERM;
	}
	if (!pidns_is_ancestor(target, active))
		return invalfc(fc, "cannot set pidns to non-descendant pidns");

	proc_set_ctx_pid_ns(ctx, fc, target);
	return 0;
}
#endif /* CONFIG_PID_NS */

static int proc_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct proc_fs_context *__safec_nullable ctx;
	struct fs_parse_result result;
	int opt, err;

	opt = fs_parse(fc, proc_fs_parameters, param, &result);
	if (opt < 0)
		return opt;

	ctx = proc_fc_ctx(fc);
	if (!ctx)
		return -EINVAL;

	switch (opt) {
	case Opt_gid:
		ctx->gid = result.uint_32;
		break;

	case Opt_hidepid:
		err = proc_parse_hidepid_param(fc, param);
		if (err)
			return err;
		break;

	case Opt_subset:
		err = proc_parse_subset_param(fc, param);
		if (err)
			return err;
		break;

	case Opt_pidns:
#ifdef CONFIG_PID_NS
		/*
		 * We would have to RCU-protect every proc_pid_ns() or
		 * proc_sb_info() access if we allowed this to be reconfigured
		 * for an existing procfs instance. Luckily, procfs instances
		 * are cheap to create, and mount-beneath would let you
		 * atomically replace an instance even with overmounts.
		 */
		if (fc->purpose == FS_CONTEXT_FOR_RECONFIGURE) {
			errorfc(fc, "cannot reconfigure pidns for existing procfs");
			return -EBUSY;
		}
		err = proc_parse_pidns_param(fc, param, &result);
		if (err)
			return err;
		break;
#else
		return proc_errorf_msg(fc, "pidns mount flag not supported on this system");
#endif

	default:
		return -EINVAL;
	}

	ctx = proc_fc_ctx(fc);
	if (!ctx)
		return -EINVAL;
	ctx->mask |= 1 << opt;
	return 0;
}

static int proc_apply_options(struct proc_fs_info *fs_info,
			       struct fs_context *fc,
			       struct user_namespace *user_ns)
{
	struct proc_fs_context *__safec_nullable ctx = proc_fc_ctx(fc);

	if (!ctx)
		return -EINVAL;

	if ((ctx->mask & (1 << Opt_subset)) &&
	    fc->purpose == FS_CONTEXT_FOR_RECONFIGURE &&
	    ctx->pidonly != fs_info->pidonly) {
		__unsafe { invalf(fc, "proc: subset=pid cannot be changed\n"); }
		return -EINVAL;
	}

	if (ctx->mask & (1 << Opt_gid))
		fs_info->pid_gid = make_kgid(user_ns, ctx->gid);
	if (ctx->mask & (1 << Opt_hidepid))
		fs_info->hide_pid = ctx->hidepid;
	if (ctx->mask & (1 << Opt_subset))
		fs_info->pidonly = ctx->pidonly;
	if (ctx->mask & (1 << Opt_pidns) &&
	    !WARN_ON_ONCE(fc->purpose == FS_CONTEXT_FOR_RECONFIGURE))
		proc_copy_ctx_pid_ns(fs_info, ctx);
	return 0;
}

static int proc_fill_super(struct super_block *s, struct fs_context *fc)
{
	struct proc_fs_context *__safec_nullable ctx = proc_fc_ctx(fc);
	struct inode *root_inode;
	struct proc_fs_info *_Owned fs_info;
	int ret;

	if (!ctx)
		return -EINVAL;

	fs_info = proc_alloc_fs_info(fc);
	if (!fs_info)
		return -ENOMEM;

	ret = proc_apply_options_cur(fs_info, fc);
	if (ret) {
		proc_free_fs_info_rcu(fs_info);
		return ret;
	}

	/* User space would break if executables or devices appear on proc */
	s->s_iflags |= SB_I_NOEXEC | SB_I_NODEV;
	s->s_flags |= SB_NODIRATIME | SB_NOSUID | SB_NOEXEC;
	s->s_blocksize = 1024;
	s->s_blocksize_bits = 10;
	s->s_magic = PROC_SUPER_MAGIC;
	s->s_time_gran = 1;
	s->s_stack_depth = FILESYSTEM_MAX_STACK_DEPTH;

	if (fs_info->pidonly == PROC_PIDONLY_ON)
		s->s_iflags |= SB_I_RESTRICTED_VARIANT;
	/* procfs dentries and inodes don't require IO to create */
	proc_sb_set_fs_info(s, fs_info);

	proc_pde_get_root();
	root_inode = __safec_proc_get_root_inode(s);
	if (!root_inode) {
		pr_err("proc_fill_super: get root inode failed\n");
		return -ENOMEM;
	}

	if (proc_sb_make_root(root_inode)) {
		pr_err("proc_fill_super: allocate dentry failed\n");
		return -ENOMEM;
	}

	ret = proc_setup_self(s);
	if (ret) {
		return ret;
	}
	return proc_setup_thread_self(s);
}

static int proc_reconfigure(struct fs_context *fc)
{
	return proc_reconfigure_apply(fc);
}

static int proc_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, proc_fill_super);
}

static void proc_fs_context_free(struct fs_context *fc)
{
	struct proc_fs_context *_Owned __safec_nullable ctx = proc_fc_take_ctx(fc);

	if (ctx)
		proc_free_fs_ctx(ctx);
}

static const struct fs_context_operations proc_fs_context_ops = {
	.free		= proc_fs_context_free,
	.parse_param	= proc_parse_param,
	.get_tree	= proc_get_tree,
	.reconfigure	= proc_reconfigure,
};

static int proc_init_fs_context(struct fs_context *fc)
{
	struct proc_fs_context *_Owned ctx;

	ctx = proc_alloc_fs_context();
	if (!ctx)
		return -ENOMEM;

	proc_init_ctx_pid_ns(ctx, fc);
	proc_fc_set_ctx(fc, ctx);
	fc->ops = &proc_fs_context_ops;
	return 0;
}

__unsafe static __always_inline void
__safec_proc_kill_sb(struct super_block *sb)
{
	struct proc_fs_info *fs_info = proc_sb_info(sb);

	kill_anon_super(sb);
	if (fs_info)
		proc_sb_free_fs_info_rcu(fs_info);
}

static void proc_kill_sb(struct super_block *sb)
{
	__safec_proc_kill_sb(sb);
}

__unsafe static struct file_system_type proc_fs_type = {
	.name			= "proc",
	.init_fs_context	= proc_init_fs_context,
	.parameters		= proc_fs_parameters,
	.kill_sb		= proc_kill_sb,
	.fs_flags		= FS_USERNS_MOUNT | FS_USERNS_MOUNT_RESTRICTED | FS_DISALLOW_NOTIFY_PERM,
};

__unsafe static __always_inline void
__safec_proc_register_fs(void)
{
	register_filesystem(&proc_fs_type);
}

void __init proc_root_init(void)
{
	proc_init_kmemcache();
	set_proc_pid_nlink();
	proc_self_init();
	proc_thread_self_init();
#ifdef __SAFE_C__
	__unsafe {
		proc_symlink("mounts", 0, "self/mounts");

		proc_net_init();
		proc_mkdir("fs", 0);
		proc_mkdir("driver", 0);
		proc_create_mount_point("fs/nfsd"); /* somewhere for the nfsd filesystem to be mounted */
#if defined(CONFIG_SUN_OPENPROMFS) || defined(CONFIG_SUN_OPENPROMFS_MODULE)
		/* just give it a mountpoint */
		proc_create_mount_point("openprom");
#endif
		proc_tty_init();
		proc_mkdir("bus", 0);
	}
#else
	proc_symlink("mounts", NULL, "self/mounts");

	proc_net_init();
	proc_mkdir("fs", NULL);
	proc_mkdir("driver", NULL);
	proc_create_mount_point("fs/nfsd"); /* somewhere for the nfsd filesystem to be mounted */
#if defined(CONFIG_SUN_OPENPROMFS) || defined(CONFIG_SUN_OPENPROMFS_MODULE)
	/* just give it a mountpoint */
	proc_create_mount_point("openprom");
#endif
	proc_tty_init();
	proc_mkdir("bus", NULL);
#endif
	proc_sys_init();

	/*
	 * Last things last. It is not like userspace processes eager
	 * to open /proc files exist at this point but register last
	 * anyway.
	 */
	__safec_proc_register_fs();
}

static int proc_root_getattr(const struct mnt_idmap *idmap,
			     const struct path *path, struct kstat *stat,
			     u32 request_mask, unsigned int query_flags)
{
	struct dentry *__safec_nullable dentry = proc_path_dentry(path);

	if (!dentry)
		return -ENOENT;
	proc_generic_fillattr(request_mask, dentry, stat);
	stat->nlink = proc_root.nlink + nr_processes();
	return 0;
}

static struct dentry *proc_root_lookup(struct inode * dir, struct dentry * dentry, unsigned int flags)
{
	if (!proc_pid_lookup(dentry, flags)) {
#ifdef __SAFE_C__
		__unsafe { return 0; }
#else
		return NULL;
#endif
	}

	return proc_lookup(dir, dentry, flags);
}

static int proc_root_readdir(struct file *file, struct dir_context *ctx)
{
	if (ctx->pos < FIRST_PROCESS_ENTRY) {
		int error = proc_readdir(file, ctx);
		if (unlikely(error <= 0))
			return error;
		ctx->pos = FIRST_PROCESS_ENTRY;
	}

	return proc_pid_readdir(file, ctx);
}

/*
 * The root /proc directory is special, as it has the
 * <pid> directories. Thus we don't use the generic
 * directory handling functions for that..
 */
static const struct file_operations proc_root_operations = {
	.read		 = generic_read_dir,
	.iterate_shared	 = proc_root_readdir,
	.llseek		= generic_file_llseek,
};

/*
 * proc root can do almost nothing..
 */
static const struct inode_operations proc_root_inode_operations = {
	.lookup		= proc_root_lookup,
	.getattr	= proc_root_getattr,
};

/*
 * This is the root "inode" in the /proc tree..
 */
__unsafe static char proc_root_name[] = "/proc";

struct proc_dir_entry proc_root = {
	.low_ino	= PROCFS_ROOT_INO,
	.namelen	= 5,
	.mode		= S_IFDIR | S_IRUGO | S_IXUGO,
	.nlink		= 2,
	.refcnt		= REFCOUNT_INIT(1),
	.proc_iops	= &proc_root_inode_operations,
	.proc_dir_ops	= &proc_root_operations,
	.parent		= &proc_root,
	.subdir		= { NULL },
	.name		= proc_root_name,
};

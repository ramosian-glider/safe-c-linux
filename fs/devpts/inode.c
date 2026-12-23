// SPDX-License-Identifier: GPL-2.0-or-later
/* -*- linux-c -*- --------------------------------------------------------- *
 *
 * linux/fs/devpts/inode.c
 *
 *  Copyright 1998-2004 H. Peter Anvin -- All Rights Reserved
 *
 * ------------------------------------------------------------------------- */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/sched.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/mount.h>
#include <linux/tty.h>
#include <linux/mutex.h>
#include <linux/magic.h>
#include <linux/idr.h>
#include <linux/devpts_fs.h>
#include <linux/fsnotify.h>
#include <linux/seq_file.h>

#define DEVPTS_DEFAULT_MODE 0600
/*
 * ptmx is a new node in /dev/pts and will be unused in legacy (single-
 * instance) mode. To prevent surprises in user space, set permissions of
 * ptmx to 0. Use 'chmod' or remount with '-o ptmxmode' to set meaningful
 * permissions.
 */
#define DEVPTS_DEFAULT_PTMX_MODE 0000
#define PTMX_MINOR	2

/*
 * sysctl support for setting limits on the number of Unix98 ptys allocated.
 * Otherwise one can eat up all kernel memory by opening /dev/ptmx repeatedly.
 */
__unsafe static int pty_limit = NR_UNIX98_PTY_DEFAULT;
__unsafe static int pty_reserve = NR_UNIX98_PTY_RESERVE;
__unsafe static int pty_limit_min;
__unsafe static int pty_limit_max = INT_MAX;
__unsafe static atomic_t pty_count = ATOMIC_INIT(0);

static const struct ctl_table pty_table[] = {
	{
		.procname	= "max",
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.data		= &pty_limit,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= &pty_limit_min,
		.extra2		= &pty_limit_max,
	}, {
		.procname	= "reserve",
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.data		= &pty_reserve,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= &pty_limit_min,
		.extra2		= &pty_limit_max,
	}, {
		.procname	= "nr",
		.maxlen		= sizeof(int),
		.mode		= 0444,
		.data		= &pty_count,
		.proc_handler	= proc_dointvec,
	},
};

struct pts_mount_opts {
	int setuid;
	int setgid;
	kuid_t   uid;
	kgid_t   gid;
	umode_t mode;
	umode_t ptmxmode;
	int reserve;
	int max;
};

enum {
	Opt_uid, Opt_gid, Opt_mode, Opt_ptmxmode, Opt_newinstance,  Opt_max,
	Opt_err
};

#ifdef __SAFE_C__
__unsafe static __always_inline int
pts_param_is_u32oct(struct p_log *log, const struct fs_parameter_spec *p,
		    struct fs_parameter *param, struct fs_parse_result *result)
{
	struct fs_parameter_spec oct_p = {
		.name = p->name,
		.type = p->type,
		.opt = p->opt,
		.flags = p->flags,
		.data = __unsafe_forge_single(const void *, 8),
	};

	return fs_param_is_u32(log, &oct_p, param, result);
}

static int devpts_param_is_u32oct(struct p_log *log,
				  const struct fs_parameter_spec *p,
				  struct fs_parameter *param,
				  struct fs_parse_result *result)
{
	return pts_param_is_u32oct(log, p, param, result);
}

static const struct fs_parameter_spec devpts_param_specs[] = {
	fsparam_gid	("gid",		Opt_gid),
	fsparam_s32	("max",		Opt_max),
	__fsparam(devpts_param_is_u32oct, "mode", Opt_mode, 0, NULL),
	fsparam_flag	("newinstance",	Opt_newinstance),
	__fsparam(devpts_param_is_u32oct, "ptmxmode", Opt_ptmxmode, 0, NULL),
	fsparam_uid	("uid",		Opt_uid),
	{}
};
#else
static const struct fs_parameter_spec devpts_param_specs[] = {
	fsparam_gid	("gid",		Opt_gid),
	fsparam_s32	("max",		Opt_max),
	fsparam_u32oct	("mode",	Opt_mode),
	fsparam_flag	("newinstance",	Opt_newinstance),
	fsparam_u32oct	("ptmxmode",	Opt_ptmxmode),
	fsparam_uid	("uid",		Opt_uid),
	{}
};
#endif

struct pts_fs_info {
	struct ida allocated_ptys;
	struct pts_mount_opts mount_opts;
	struct super_block *_Unchecked sb;
	struct inode *_Unchecked ptmx_inode; // borrowed
};

__unsafe static inline struct pts_fs_info *DEVPTS_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}

__unsafe static __always_inline struct vfsmount *__safec_nullable
pts_path_mnt(const struct path *path)
{
	return path->mnt;
}

__unsafe static __always_inline struct super_block *
pts_mnt_sb(const struct vfsmount *mnt)
{
	return mnt->mnt_sb;
}

__unsafe static __always_inline struct dentry *__safec_nullable
pts_sb_root(const struct super_block *sb)
{
	return sb->s_root;
}

static __always_inline struct super_block *
pts_dentry_sb(const struct dentry *dentry)
{
	__unsafe { return dentry->d_sb; }
}

__unsafe static __always_inline bool
pts_mnt_is_root(const struct vfsmount *mnt, const struct path *path)
{
	return mnt->mnt_root == path->dentry;
}

__unsafe static __always_inline bool
pts_mnt_root_is_sb_root(const struct vfsmount *mnt,
			const struct super_block *sb)
{
	return mnt->mnt_root != sb->s_root;
}

__unsafe static __always_inline struct vfsmount *
pts_err_mnt(const struct file *anchor, long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline struct pts_fs_info *
pts_err_fsi(const struct file *anchor, long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline void pts_dput_path_dentry(struct path *path)
{
	dput(path->dentry);
}

__unsafe static __always_inline struct pts_fs_info *__safec_nullable
pts_fc_fsi(const struct fs_context *fc)
{
	return fc->s_fs_info;
}

static __always_inline struct dentry *__safec_nullable
pts_fc_root(const struct fs_context *fc)
{
	__unsafe { return fc->root; }
}

__unsafe static __always_inline void
pts_sb_set_ops(struct super_block *s, const struct super_operations *ops)
{
	s->s_op = ops;
}

static __always_inline struct super_block *
pts_fsi_sb(const struct pts_fs_info *fsi)
{
	__unsafe { return fsi->sb; }
}

__unsafe static __always_inline struct dentry *
pts_err_dentry(const struct pts_fs_info *anchor, long err)
{
	return ERR_PTR(err);
}

static __always_inline struct dentry *__safec_nullable
pts_d_alloc_pty_name(struct dentry *root, int index)
{
	char s[12];

	__unsafe {
		sprintf(s, "%d", index);
		return d_alloc_name(root, s);
	}
}

__unsafe static __always_inline struct inode *
pts_d_inode(const struct dentry *dentry)
{
	return d_inode(dentry);
}

__unsafe static __always_inline struct inode *
pts_d_parent_inode(const struct dentry *dentry)
{
	return d_inode(dentry->d_parent);
}

__unsafe static __always_inline void
pts_set_inode_ids(struct inode *inode, const struct pts_mount_opts *opts)
{
	inode->i_uid = (opts && opts->setuid) ? opts->uid : current_fsuid();
	inode->i_gid = (opts && opts->setgid) ? opts->gid : current_fsgid();
}

__unsafe static __always_inline void
pts_set_ptmx_mode(struct pts_fs_info *fsi, umode_t mode)
{
	fsi->ptmx_inode->i_mode = mode;
}

__unsafe static __always_inline void
pts_show_opts_seq(struct seq_file *seq, const struct pts_mount_opts *opts)
{
	if (opts->setuid)
		seq_printf(seq, ",uid=%u",
			   from_kuid_munged(&init_user_ns, opts->uid));
	if (opts->setgid)
		seq_printf(seq, ",gid=%u",
			   from_kgid_munged(&init_user_ns, opts->gid));
	seq_printf(seq, ",mode=%03o", opts->mode);
	seq_printf(seq, ",ptmxmode=%03o", opts->ptmxmode);
	if (opts->max < NR_UNIX98_PTY_MAX)
		seq_printf(seq, ",max=%d", opts->max);
}

__unsafe static __always_inline void
pts_set_dir_inode_ops(struct inode *inode,
		      const struct inode_operations *i_op,
		      const struct file_operations *i_fop)
{
	inode->i_op = i_op;
	inode->i_fop = i_fop;
}

__unsafe static __always_inline struct pts_fs_info *_Owned __safec_nullable
pts_alloc_fsi(void)
{
	return kzalloc_obj(struct pts_fs_info);
}

static __always_inline void *__safec_nullable
pts_dentry_fsdata(const struct dentry *dentry)
{
	__unsafe { return dentry->d_fsdata; }
}

static __always_inline void
pts_set_dentry_fsdata(struct dentry *dentry, void *__safec_nullable priv)
{
	__unsafe { dentry->d_fsdata = priv; }
}

__unsafe static __always_inline int
pts_inval_max(struct fs_context *fc, const char *msg)
{
	return invalf(fc, "%s", msg);
}

__unsafe static __always_inline int
pts_make_sb_root(struct inode *inode)
{
	struct super_block *s = inode->i_sb;

	s->s_root = d_make_root(inode);
	if (!s->s_root) {
		pr_err("get root dentry failed\n");
		return -ENOMEM;
	}
	return 0;
}

static int devpts_ptmx_path(struct path *path)
{
	struct super_block *sb;
	struct vfsmount *__safec_nullable mnt;
	int err;

	/* Is a devpts filesystem at "pts" in the same directory? */
	err = path_pts(path);
	if (err)
		return err;

	mnt = pts_path_mnt(path);
	if (!mnt)
		return -ENODEV;

	/* Is the path the root of a devpts filesystem? */
	sb = pts_mnt_sb(mnt);
	if ((sb->s_magic != DEVPTS_SUPER_MAGIC) ||
	    pts_mnt_root_is_sb_root(mnt, sb))
		return -ENODEV;

	return 0;
}

/*
 * Try to find a suitable devpts filesystem. We support the following
 * scenarios:
 * - The ptmx device node is located in the same directory as the devpts
 *   mount where the pts device nodes are located.
 *   This is e.g. the case when calling open on the /dev/pts/ptmx device
 *   node when the devpts filesystem is mounted at /dev/pts.
 * - The ptmx device node is located outside the devpts filesystem mount
 *   where the pts device nodes are located. For example, the ptmx device
 *   is a symlink, separate device node, or bind-mount.
 *   A supported scenario is bind-mounting /dev/pts/ptmx to /dev/ptmx and
 *   then calling open on /dev/ptmx. In this case a suitable pts
 *   subdirectory can be found in the common parent directory /dev of the
 *   devpts mount and the ptmx bind-mount, after resolving the /dev/ptmx
 *   bind-mount.
 *   If no suitable pts subdirectory can be found this function will fail.
 *   This is e.g. the case when bind-mounting /dev/pts/ptmx to /ptmx.
 */
__unsafe static __always_inline struct vfsmount *
pts_find_mnt(struct file *filp, struct pts_fs_info *fsi)
{
	struct path path = filp->f_path;
	struct vfsmount *__safec_nullable mnt;
	int err = 0;

	path_get(&path);

	/* Walk upward while the start point is a bind mount of
	 * a single file.
	 */
	while ((mnt = path.mnt) != NULL && mnt->mnt_root == path.dentry)
		if (follow_up(&path) == 0)
			break;

	/* devpts_ptmx_path() finds a devpts fs or returns an error. */
	mnt = path.mnt;
	if (!mnt) {
		err = -ENODEV;
	} else if ((mnt->mnt_sb->s_magic != DEVPTS_SUPER_MAGIC) ||
		   (DEVPTS_SB(mnt->mnt_sb) != fsi)) {
		err = devpts_ptmx_path(&path);
		mnt = path.mnt;
	}
	dput(path.dentry);
	if (!err && mnt && DEVPTS_SB(mnt->mnt_sb) == fsi)
		return mnt;

	mntput(mnt);
	return ERR_PTR(err ? err : -ENODEV);
}

struct vfsmount *devpts_mntget(struct file *filp, struct pts_fs_info *fsi)
{
	return pts_find_mnt(filp, fsi);
}

__unsafe static __always_inline struct pts_fs_info *
pts_acquire_fsi(struct file *filp)
{
	struct path path = filp->f_path;
	struct vfsmount *__safec_nullable mnt;
	struct super_block *sb;
	int err;

	path_get(&path);

	/* Has the devpts filesystem already been found? */
	mnt = path.mnt;
	if (!mnt) {
		path_put(&path);
		return ERR_PTR(-ENODEV);
	}
	if (mnt->mnt_sb->s_magic != DEVPTS_SUPER_MAGIC) {
		err = devpts_ptmx_path(&path);
		if (err) {
			path_put(&path);
			return ERR_PTR(err);
		}
		mnt = path.mnt;
		if (!mnt) {
			path_put(&path);
			return ERR_PTR(-ENODEV);
		}
	}

	/*
	 * pty code needs to hold extra references in case of last /dev/tty close
	 */
	sb = mnt->mnt_sb;
	atomic_inc(&sb->s_active);
	path_put(&path);
	return DEVPTS_SB(sb);
}

struct pts_fs_info *devpts_acquire(struct file *filp)
{
	return pts_acquire_fsi(filp);
}

void devpts_release(struct pts_fs_info *fsi)
{
	__unsafe { deactivate_super(fsi->sb); }
}

/*
 * devpts_parse_param - Parse mount parameters
 */
static int devpts_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct pts_fs_info *__safec_nullable __single fsi = pts_fc_fsi(fc);
	struct pts_mount_opts *opts;

	if (!fsi)
		return -EINVAL;
	opts = &fsi->mount_opts;
	struct fs_parse_result result;
	int opt;

	opt = fs_parse(fc, devpts_param_specs, param, &result);
	if (opt < 0)
		return opt;

	fsi = pts_fc_fsi(fc);
	if (!fsi)
		return -EINVAL;
	opts = &fsi->mount_opts;

	switch (opt) {
	case Opt_uid:
		opts->uid = result.uid;
		opts->setuid = 1;
		break;
	case Opt_gid:
		opts->gid = result.gid;
		opts->setgid = 1;
		break;
	case Opt_mode:
		opts->mode = result.uint_32 & S_IALLUGO;
		break;
	case Opt_ptmxmode:
		opts->ptmxmode = result.uint_32 & S_IALLUGO;
		break;
	case Opt_newinstance:
		break;
	case Opt_max:
		if (result.uint_32 > NR_UNIX98_PTY_MAX)
			return pts_inval_max(fc, "max out of range");
		if (result.uint_32 == 0)
			return pts_inval_max(fc, "max must be greater than 0");
		opts->max = result.uint_32;
		break;
	}

	return 0;
}

__unsafe static __always_inline void
pts_set_inode_ids_from_sb(struct inode *inode)
{
	pts_set_inode_ids(inode, &DEVPTS_SB(inode->i_sb)->mount_opts);
}

__unsafe static __always_inline int
pts_finish_ptmx_inode(struct dentry *dentry, umode_t mode)
{
	struct inode *inode = new_inode(dentry->d_sb);

	if (!inode) {
		pr_err("Unable to alloc inode for ptmx node\n");
		simple_done_creating(dentry);
		return -ENOMEM;
	}
	inode->i_ino = 2;
	simple_inode_init_ts(inode);
	init_special_inode(inode, mode, MKDEV(TTYAUX_MAJOR, 2));
	pts_set_inode_ids(inode, NULL);
	DEVPTS_SB(dentry->d_sb)->ptmx_inode = inode;
	d_make_persistent(dentry, inode);
	simple_done_creating(dentry);
	return 0;
}

__unsafe static __always_inline struct dentry *__safec_nullable
pts_create_pty_dentry(struct inode *inode, int index, void *priv)
{
	struct dentry *__safec_nullable root = pts_sb_root(inode->i_sb);
	struct dentry *__safec_nullable dentry;

	if (!root) {
		iput(inode);
		return NULL;
	}
	dentry = pts_d_alloc_pty_name(root, index);
	if (!dentry) {
		iput(inode);
		return NULL;
	}
	pts_set_dentry_fsdata(dentry, priv);
	d_make_persistent(dentry, inode);
	fsnotify_create(pts_d_inode(root), dentry);
	dput(dentry);
	return dentry;
}

static int mknod_ptmx(struct super_block *sb, struct fs_context *fc)
{
	int mode;
	struct dentry *dentry;
	struct inode *inode;
	struct pts_fs_info *fsi = DEVPTS_SB(sb);
	struct pts_mount_opts *opts = &fsi->mount_opts;
	umode_t ptmxmode = opts->ptmxmode;
	struct dentry *__safec_nullable root = pts_sb_root(sb);

	if (!root)
		return -EINVAL;
	dentry = simple_start_creating(root, "ptmx");
	if (IS_ERR(dentry)) {
		pr_err("Unable to alloc dentry for ptmx node\n");
		return PTR_ERR(dentry);
	}

	/*
	 * Create a new 'ptmx' node in this mount of devpts.
	 */
	mode = S_IFCHR|ptmxmode;
	return pts_finish_ptmx_inode(dentry, mode);
}

static void update_ptmx_mode(struct pts_fs_info *fsi)
{
	pts_set_ptmx_mode(fsi, S_IFCHR | fsi->mount_opts.ptmxmode);
}

static int devpts_reconfigure(struct fs_context *fc)
{
	struct dentry *__safec_nullable root = pts_fc_root(fc);
	struct pts_fs_info *fsi;
	struct pts_fs_info *__safec_nullable __single new = pts_fc_fsi(fc);

	if (!root || !new)
		return -EINVAL;
	fsi = DEVPTS_SB(pts_dentry_sb(root));
#ifdef __SAFE_C__
	new = pts_fc_fsi(fc);
	if (!new)
		return -EINVAL;
#endif

	/* Apply the revised options.  We don't want to change ->reserve.
	 * Ideally, we'd update each option conditionally on it having been
	 * explicitly changed, but the default is to reset everything so that
	 * would break UAPI...
	 */
	fsi->mount_opts.setuid		= new->mount_opts.setuid;
	fsi->mount_opts.setgid		= new->mount_opts.setgid;
	fsi->mount_opts.uid		= new->mount_opts.uid;
	fsi->mount_opts.gid		= new->mount_opts.gid;
	fsi->mount_opts.mode		= new->mount_opts.mode;
	fsi->mount_opts.ptmxmode	= new->mount_opts.ptmxmode;
	fsi->mount_opts.max		= new->mount_opts.max;

	/*
	 * parse_mount_options() restores options to default values
	 * before parsing and may have changed ptmxmode. So, update the
	 * mode in the inode too. Bogus options don't fail the remount,
	 * so do this even on error return.
	 */
	update_ptmx_mode(fsi);

	return 0;
}

static int devpts_show_options(struct seq_file *seq, struct dentry *root)
{
	struct pts_fs_info *fsi = DEVPTS_SB(pts_dentry_sb(root));

	pts_show_opts_seq(seq, &fsi->mount_opts);
	return 0;
}

static const struct super_operations devpts_sops = {
	.statfs		= simple_statfs,
	.show_options	= devpts_show_options,
};

static int devpts_fill_super(struct super_block *s, struct fs_context *fc)
{
	struct pts_fs_info *fsi = DEVPTS_SB(s);
	struct inode *inode;

	s->s_iflags &= ~SB_I_NODEV;
	s->s_blocksize = 1024;
	s->s_blocksize_bits = 10;
	s->s_magic = DEVPTS_SUPER_MAGIC;
	pts_sb_set_ops(s, &devpts_sops);
	s->s_d_flags = DCACHE_DONTCACHE;
	s->s_time_gran = 1;
#ifdef __SAFE_C__
	fsi = DEVPTS_SB(s);
#endif
	fsi->sb = s;

	inode = new_inode(s);
	if (!inode)
		return -ENOMEM;
	inode->i_ino = 1;
	simple_inode_init_ts(inode);
	inode->i_mode = S_IFDIR | S_IRUGO | S_IXUGO | S_IWUSR;
	pts_set_dir_inode_ops(inode, &simple_dir_inode_operations,
			      &simple_dir_operations);
	set_nlink(inode, 2);

	if (pts_make_sb_root(inode))
		return -ENOMEM;

	return mknod_ptmx(s, fc);
}

/*
 * devpts_get_tree()
 *
 *     Mount a new (private) instance of devpts.  PTYs created in this
 *     instance are independent of the PTYs in other devpts instances.
 */
static int devpts_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, devpts_fill_super);
}

static __always_inline void pts_free_fc_fsi(struct fs_context *fc)
{
	__unsafe { kfree(fc->s_fs_info); }
}

static void devpts_free_fc(struct fs_context *fc)
{
	pts_free_fc_fsi(fc);
}

static const struct fs_context_operations devpts_context_ops = {
	.free		= devpts_free_fc,
	.parse_param	= devpts_parse_param,
	.get_tree	= devpts_get_tree,
	.reconfigure	= devpts_reconfigure,
};

__unsafe static __always_inline bool pts_in_init_mnt_ns(void)
{
	return current->nsproxy->mnt_ns == init_task.nsproxy->mnt_ns;
}

__unsafe static __always_inline void
pts_attach_fc_fsi(struct fs_context *fc, struct pts_fs_info *_Owned fsi,
		  const struct fs_context_operations *ops)
{
	fc->s_fs_info = fsi;
	fc->ops = ops;
}

/*
 * Set up the filesystem mount context.
 */
static int devpts_init_fs_context(struct fs_context *fc)
{
	struct pts_fs_info *_Owned __safec_nullable fsi;

	fsi = pts_alloc_fsi();
	if (!fsi)
		return -ENOMEM;

	ida_init(&fsi->allocated_ptys);
	fsi->mount_opts.uid     = GLOBAL_ROOT_UID;
	fsi->mount_opts.gid     = GLOBAL_ROOT_GID;
	fsi->mount_opts.mode    = DEVPTS_DEFAULT_MODE;
	fsi->mount_opts.ptmxmode = DEVPTS_DEFAULT_PTMX_MODE;
	fsi->mount_opts.max     = NR_UNIX98_PTY_MAX;

	if (fc->purpose == FS_CONTEXT_FOR_MOUNT && pts_in_init_mnt_ns())
		fsi->mount_opts.reserve = true;

	pts_attach_fc_fsi(fc, fsi, &devpts_context_ops);
	return 0;
}

__unsafe static __always_inline void pts_free_fsi(struct pts_fs_info *fsi)
{
	kfree(fsi);
}

static void devpts_kill_sb(struct super_block *sb)
{
	struct pts_fs_info *fsi = DEVPTS_SB(sb);

	if (fsi)
		ida_destroy(&fsi->allocated_ptys);
	pts_free_fsi(fsi);
	kill_anon_super(sb);
}

__unsafe static struct file_system_type devpts_fs_type = {
	.name		= "devpts",
	.init_fs_context = devpts_init_fs_context,
	.parameters	= devpts_param_specs,
	.kill_sb	= devpts_kill_sb,
	.fs_flags	= FS_USERNS_MOUNT,
};

/*
 * The normal naming convention is simply /dev/pts/<number>; this conforms
 * to the System V naming convention
 */

int devpts_new_index(struct pts_fs_info *fsi)
{
	int index = -ENOSPC;

	if (atomic_inc_return(&pty_count) >= (pty_limit -
			  (fsi->mount_opts.reserve ? 0 : pty_reserve)))
		goto out;

	index = ida_alloc_max(&fsi->allocated_ptys, fsi->mount_opts.max - 1,
			GFP_KERNEL);

out:
	if (index < 0)
		atomic_dec(&pty_count);
	return index;
}

void devpts_kill_index(struct pts_fs_info *fsi, int idx)
{
	ida_free(&fsi->allocated_ptys, idx);
	atomic_dec(&pty_count);
}

/**
 * devpts_pty_new -- create a new inode in /dev/pts/
 * @fsi: Filesystem info for this instance.
 * @index: used as a name of the node
 * @priv: what's given back by devpts_get_priv
 *
 * The dentry for the created inode is returned.
 * Remove it from /dev/pts/ with devpts_pty_kill().
 */
struct dentry *devpts_pty_new(struct pts_fs_info *fsi, int index, void *priv)
{
	struct dentry *__safec_nullable dentry;
	struct super_block *sb = pts_fsi_sb(fsi);
	struct inode *inode;
	struct dentry *__safec_nullable root;
	struct pts_mount_opts *opts;
	umode_t mode;

	root = pts_sb_root(sb);
	if (!root)
		return pts_err_dentry(fsi, -EINVAL);
	opts = &fsi->mount_opts;
	mode = opts->mode;

	inode = new_inode(sb);
	if (!inode)
		return pts_err_dentry(fsi, -ENOMEM);

	inode->i_ino = index + 3;
	pts_set_inode_ids_from_sb(inode);
	simple_inode_init_ts(inode);
	init_special_inode(inode, S_IFCHR|mode, MKDEV(UNIX98_PTY_SLAVE_MAJOR, index));

	dentry = pts_create_pty_dentry(inode, index, priv);
	if (!dentry)
		return pts_err_dentry(fsi, -ENOMEM);
	return dentry; // borrowed
}

/**
 * devpts_get_priv -- get private data for a slave
 * @dentry: dentry of the slave
 *
 * Returns whatever was passed as priv in devpts_pty_new for a given inode.
 */
void *__safec_nullable devpts_get_priv(struct dentry *dentry)
{
	if (pts_dentry_sb(dentry)->s_magic != DEVPTS_SUPER_MAGIC)
		return NULL;
	return pts_dentry_fsdata(dentry);
}

/**
 * devpts_pty_kill -- remove inode form /dev/pts/
 * @dentry: dentry of the slave to be removed
 *
 * This is an inverse operation of devpts_pty_new.
 */
__unsafe static __always_inline void pts_fsnotify_unlink(struct dentry *dentry)
{
	fsnotify_unlink(pts_d_parent_inode(dentry), dentry);
}

void devpts_pty_kill(struct dentry *dentry)
{
	WARN_ON_ONCE(pts_dentry_sb(dentry)->s_magic != DEVPTS_SUPER_MAGIC);

	pts_set_dentry_fsdata(dentry, NULL);
	drop_nlink(pts_d_inode(dentry));
	d_drop(dentry);
	pts_fsnotify_unlink(dentry);
	d_make_discardable(dentry);
}

__unsafe static __always_inline int __safec_init_devpts_fs(void)
{
	int err = register_filesystem(&devpts_fs_type);
	if (!err) {
		register_sysctl("kernel/pty", pty_table);
	}
	return err;
}

static int __init init_devpts_fs(void)
{
	return __safec_init_devpts_fs();
}
module_init(init_devpts_fs)

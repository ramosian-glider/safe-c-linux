/*
 * Resizable simple ram filesystem for Linux.
 *
 * Copyright (C) 2000 Linus Torvalds.
 *               2000 Transmeta Corp.
 *
 * Usage limits added by David Gibson, Linuxcare Australia.
 * This file is released under the GPL.
 */

/*
 * NOTE! This filesystem is probably most useful
 * not as a real filesystem, but as an example of
 * how virtual filesystems can be written.
 *
 * It doesn't get much simpler than this. Consider
 * that this file implements the full semantics of
 * a POSIX-compliant read-write filesystem.
 *
 * Note in particular how the filesystem does not
 * need to implement any data structures of its own
 * to keep track of the virtual data: using the VFS
 * caches is sufficient.
 */

#include <linux/fs.h>
#include <linux/pagemap.h>
#include <linux/highmem.h>
#include <linux/time.h>
#include <linux/init.h>
#include <linux/string.h>
#include <linux/backing-dev.h>
#include <linux/ramfs.h>
#include <linux/sched.h>
#include <linux/parser.h>
#include <linux/magic.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/seq_file.h>
#include "internal.h"

struct ramfs_mount_opts {
	umode_t mode;
};

struct ramfs_fs_info {
	struct ramfs_mount_opts mount_opts;
};

#define RAMFS_DEFAULT_MODE	0755

static const struct super_operations ramfs_ops;
static const struct inode_operations ramfs_dir_inode_operations;

__unsafe static __always_inline void
__safec_ramfs_inode_init_owner(struct inode *inode, const struct inode *__safec_nullable dir,
			       umode_t mode)
{
	inode_init_owner(&nop_mnt_idmap, inode, dir, mode);
}

__unsafe static __always_inline void
__safec_ramfs_init_mapping(struct inode *inode)
{
	inode->i_mapping->a_ops = &ram_aops;
	mapping_set_gfp_mask(inode->i_mapping, GFP_HIGHUSER);
	mapping_set_unevictable(inode->i_mapping);
}

__unsafe static __always_inline void
__safec_ramfs_init_mode(struct inode *inode, umode_t mode, dev_t dev)
{
	switch (mode & S_IFMT) {
	default:
		init_special_inode(inode, mode, dev);
		break;
	case S_IFREG:
		inode->i_op = &ramfs_file_inode_operations;
		inode->i_fop = &ramfs_file_operations;
		break;
	case S_IFDIR:
		inode->i_op = &ramfs_dir_inode_operations;
		inode->i_fop = &simple_dir_operations;

		/* directory inodes start off with i_nlink == 2 (for "." entry) */
		inc_nlink(inode);
		break;
	case S_IFLNK:
		inode->i_op = &page_symlink_inode_operations;
		inode_nohighmem(inode);
		break;
	}
}

struct inode *ramfs_get_inode(struct super_block *sb,
				const struct inode *dir, umode_t mode, dev_t dev)
{
	struct inode * inode = new_inode(sb);

	if (inode) {
		inode->i_ino = get_next_ino();
		__safec_ramfs_inode_init_owner(inode, dir, mode);
		__safec_ramfs_init_mapping(inode);
		simple_inode_init_ts(inode);
		__safec_ramfs_init_mode(inode, mode, dev);
	}
	return inode;
}

__unsafe static __always_inline struct super_block *
__safec_ramfs_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}

__unsafe static __always_inline struct timespec64
__safec_ramfs_inode_set_mtime(struct inode *inode, struct timespec64 ts)
{
	return inode_set_mtime_to_ts(inode, ts);
}

/*
 * File creation. Allocate an inode, and we're done..
 */
/* SMP-safe */
__unsafe static __always_inline struct inode *__safec_nullable
ramfs_get_inode_dir(struct inode *dir, umode_t mode, dev_t dev)
{
	return ramfs_get_inode(__safec_ramfs_inode_sb(dir), dir, mode, dev);
}

__unsafe static __always_inline struct inode *__safec_nullable
__safec_ramfs_init_sec_dentry_dir(struct inode *dir,
				  struct dentry *dentry, umode_t mode,
				  dev_t dev, int *error_out)
{
	struct inode *inode = ramfs_get_inode(dir->i_sb, dir, mode, dev);
	int error;

	if (!inode) {
		*error_out = -ENOSPC;
		return NULL;
	}
	error = security_inode_init_security(inode, dir, &dentry->d_name,
					     NULL, NULL);
	if (error) {
		iput(inode);
		*error_out = error;
		return NULL;
	}
	*error_out = 0;
	return inode;
}

__unsafe static __always_inline struct inode *__safec_nullable
__safec_ramfs_tmpfile_inode(struct inode *dir, struct file *file, umode_t mode,
			    int *err)
{
	struct inode *inode = ramfs_get_inode(dir->i_sb, dir, mode, 0);

	if (!inode) {
		*err = -ENOSPC;
		return NULL;
	}
	*err = security_inode_init_security(inode, dir,
					    &file_dentry(file)->d_name,
					    NULL, NULL);
	if (*err) {
		iput(inode);
		return NULL;
	}
	return inode;
}

static int
ramfs_mknod(const struct mnt_idmap *idmap, struct inode *dir,
	    struct dentry *dentry, umode_t mode, dev_t dev)
{
	int error = 0;
	struct inode *__single __safec_nullable inode =
		__safec_ramfs_init_sec_dentry_dir(dir, dentry, mode, dev,
						  &error);

	if (inode) {
		d_make_persistent(dentry, inode);
		__safec_ramfs_inode_set_mtime(dir,
					      inode_set_ctime_current(dir));
	}
	return error;
}

__unsafe static __always_inline int
__safec_ramfs_mknod_nop(struct inode *dir, struct dentry *dentry,
			umode_t mode, dev_t dev)
{
	return ramfs_mknod(&nop_mnt_idmap, dir, dentry, mode, dev);
}

__unsafe static struct dentry *ramfs_mkdir(const struct mnt_idmap *idmap,
					   struct inode *dir,
					   struct dentry *dentry, umode_t mode)
{
	int retval = ramfs_mknod(&nop_mnt_idmap, dir, dentry, mode, 0);
	if (!retval)
		inc_nlink(dir);
	return ERR_PTR(retval);
}

static int ramfs_create(const struct mnt_idmap *idmap, struct inode *dir,
			struct dentry *dentry, umode_t mode)
{
	return __safec_ramfs_mknod_nop(dir, dentry, mode | S_IFREG, 0);
}

static int ramfs_symlink(const struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *dentry, const char *symname)
{
	int error = 0;
	struct inode *__single __safec_nullable inode =
		__safec_ramfs_init_sec_dentry_dir(dir, dentry,
						  S_IFLNK|S_IRWXUGO, 0,
						  &error);

	if (inode) {
		int l = strlen(symname)+1;

		error = page_symlink(inode, symname, l);
		if (!error) {
			d_make_persistent(dentry, inode);
			__safec_ramfs_inode_set_mtime(dir,
						      inode_set_ctime_current(dir));
		} else
			iput(inode);
	}
	return error;
}

__unsafe static __always_inline int
__safec_ramfs_init_sec_file(struct inode *inode, struct inode *dir,
			    struct file *file)
{
	return security_inode_init_security(inode, dir,
					    &file_dentry(file)->d_name,
					    NULL, NULL);
}

__unsafe static __always_inline int
__safec_ramfs_finish_open_simple(struct file *file, int error)
{
	return finish_open_simple(file, error);
}

static int ramfs_tmpfile(const struct mnt_idmap *idmap,
			 struct inode *dir, struct file *file, umode_t mode)
{
	struct inode *__safec_nullable inode;
	int error = 0;

	inode = __safec_ramfs_tmpfile_inode(dir, file, mode, &error);
	if (inode)
		d_tmpfile(file, inode);
	return __safec_ramfs_finish_open_simple(file, error);
}

static const struct inode_operations ramfs_dir_inode_operations = {
	.create		= ramfs_create,
	.lookup		= simple_lookup,
	.link		= simple_link,
	.unlink		= simple_unlink,
	.symlink	= ramfs_symlink,
	.mkdir		= ramfs_mkdir,
	.rmdir		= simple_rmdir,
	.mknod		= ramfs_mknod,
	.rename		= simple_rename,
	.tmpfile	= ramfs_tmpfile,
};

__unsafe static __always_inline struct ramfs_fs_info *__single
__safec_ramfs_dentry_info(const struct dentry *root)
{
	return root->d_sb->s_fs_info;
}

__unsafe static __always_inline void
__safec_ramfs_show_mode(struct seq_file *m, umode_t mode)
{
	seq_printf(m, ",mode=%o", mode);
}

/*
 * Display the mount options in /proc/mounts.
 */
static int ramfs_show_options(struct seq_file *m, struct dentry *root)
{
	struct ramfs_fs_info *__single fsi = __safec_ramfs_dentry_info(root);

	if (fsi->mount_opts.mode != RAMFS_DEFAULT_MODE)
		__safec_ramfs_show_mode(m, fsi->mount_opts.mode);
	return 0;
}

static const struct super_operations ramfs_ops = {
	.statfs		= simple_statfs,
	.drop_inode	= inode_just_drop,
	.show_options	= ramfs_show_options,
};

enum ramfs_param {
	Opt_mode,
};

#ifdef __SAFE_C__
__unsafe static __always_inline const void *_Unchecked
__safec_ramfs_oct_data(void)
{
	return __unsafe_forge_single(const void *, 8);
}

static int ramfs_param_is_u32oct(struct p_log *log,
				 const struct fs_parameter_spec *p,
				 struct fs_parameter *param,
				 struct fs_parse_result *result)
{
	struct fs_parameter_spec oct_p = {
		.name = p->name,
		.type = p->type,
		.opt = p->opt,
		.flags = p->flags,
		.data = __safec_ramfs_oct_data(),
	};

	return fs_param_is_u32(log, &oct_p, param, result);
}

const struct fs_parameter_spec ramfs_fs_parameters[] = {
	__fsparam(ramfs_param_is_u32oct, "mode", Opt_mode, 0, NULL),
	{}
};
#else
const struct fs_parameter_spec ramfs_fs_parameters[] = {
	fsparam_u32oct("mode",	Opt_mode),
	{}
};
#endif

__unsafe static __always_inline struct ramfs_fs_info *__safec_nullable __single
__safec_ramfs_fc_info(const struct fs_context *fc)
{
	return fc->s_fs_info;
}

static int ramfs_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct fs_parse_result result;
	struct ramfs_fs_info *__safec_nullable __single fsi;
	int opt;

	if (!__safec_ramfs_fc_info(fc))
		return -EINVAL;

	opt = fs_parse(fc, ramfs_fs_parameters, param, &result);
	if (opt == -ENOPARAM) {
		opt = vfs_parse_fs_param_source(fc, param);
		if (opt != -ENOPARAM)
			return opt;
		/*
		 * We might like to report bad mount options here;
		 * but traditionally ramfs has ignored all mount options,
		 * and as it is used as a !CONFIG_SHMEM simple substitute
		 * for tmpfs, better continue to ignore other mount options.
		 */
		return 0;
	}
	if (opt < 0)
		return opt;

	fsi = __safec_ramfs_fc_info(fc);
	if (!fsi)
		return -EINVAL;

	switch (opt) {
	case Opt_mode:
		fsi->mount_opts.mode = result.uint_32 & S_IALLUGO;
		break;
	}

	return 0;
}

__unsafe static __always_inline int
__safec_ramfs_setup_sb(struct super_block *sb)
{
	struct ramfs_fs_info *__single fsi = sb->s_fs_info;
	struct inode *inode;

	sb->s_maxbytes		= MAX_LFS_FILESIZE;
	sb->s_blocksize		= PAGE_SIZE;
	sb->s_blocksize_bits	= PAGE_SHIFT;
	sb->s_magic		= RAMFS_MAGIC;
	sb->s_op		= &ramfs_ops;
	sb->s_d_flags		= DCACHE_DONTCACHE;
	sb->s_time_gran		= 1;

	inode = ramfs_get_inode(sb, NULL, S_IFDIR | fsi->mount_opts.mode, 0);
	sb->s_root = d_make_root(inode);
	if (!sb->s_root)
		return -ENOMEM;

	return 0;
}

static int ramfs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	return __safec_ramfs_setup_sb(sb);
}

static int ramfs_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, ramfs_fill_super);
}

static __always_inline void
__safec_ramfs_free_fc_info(struct fs_context *fc)
{
#ifdef __SAFE_C__
	__unsafe {
		kfree(fc->s_fs_info);
	}
#else
	kfree(fc->s_fs_info);
#endif
}

static void ramfs_free_fc(struct fs_context *fc)
{
	__safec_ramfs_free_fc_info(fc);
}

static const struct fs_context_operations ramfs_context_ops = {
	.free		= ramfs_free_fc,
	.parse_param	= ramfs_parse_param,
	.get_tree	= ramfs_get_tree,
};

__unsafe static __always_inline void
__safec_ramfs_fc_set_info(struct fs_context *fc, struct ramfs_fs_info *_Owned fsi)
{
	fc->s_fs_info = fsi;
}

__unsafe static __always_inline void
__safec_ramfs_sb_free_info(struct super_block *sb)
{
	kfree(sb->s_fs_info);
}

int ramfs_init_fs_context(struct fs_context *fc)
{
	struct ramfs_fs_info *_Owned __safec_nullable fsi;

	fsi = kzalloc(sizeof(*fsi), GFP_KERNEL);
	if (!fsi)
		return -ENOMEM;

	fsi->mount_opts.mode = RAMFS_DEFAULT_MODE;
	__safec_ramfs_fc_set_info(fc, fsi);
	fc->ops = &ramfs_context_ops;
	return 0;
}

void ramfs_kill_sb(struct super_block *sb)
{
	__safec_ramfs_sb_free_info(sb);
	kill_anon_super(sb);
}

__unsafe static struct file_system_type ramfs_fs_type = {
	.name		= "ramfs",
	.init_fs_context = ramfs_init_fs_context,
	.parameters	= ramfs_fs_parameters,
	.kill_sb	= ramfs_kill_sb,
	.fs_flags	= FS_USERNS_MOUNT,
};

__unsafe static __always_inline int __safec_init_ramfs_fs(void)
{
	return register_filesystem(&ramfs_fs_type);
}

static int __init init_ramfs_fs(void)
{
	return __safec_init_ramfs_fs();
}
fs_initcall(init_ramfs_fs);

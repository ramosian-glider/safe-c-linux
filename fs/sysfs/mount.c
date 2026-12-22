// SPDX-License-Identifier: GPL-2.0
/*
 * fs/sysfs/symlink.c - operations for initializing and mounting sysfs
 *
 * Copyright (c) 2001-3 Patrick Mochel
 * Copyright (c) 2007 SUSE Linux Products GmbH
 * Copyright (c) 2007 Tejun Heo <teheo@suse.de>
 *
 * Please see Documentation/filesystems/sysfs.rst for more information.
 */

#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/user_namespace.h>
#include <linux/fs_context.h>
#include <net/net_namespace.h>

#include "sysfs.h"

struct sysfs_root_box {
	struct kernfs_root *_Unchecked __safec_nullable ptr;
};
__unsafe static struct sysfs_root_box sysfs_root_box;
#define sysfs_root (sysfs_root_box.ptr)
__unsafe struct kernfs_node *__safec_nullable sysfs_root_kn;

__unsafe static __always_inline struct kernfs_fs_context *__safec_nullable
sysfs_fc_kfc(const struct fs_context *fc)
{
	return fc->fs_private;
}

__unsafe static __always_inline void
sysfs_fc_free_kfc(struct fs_context *fc, struct kernfs_fs_context *kfc)
{
	if (kfc->ns_tag)
		kobj_ns_drop(KOBJ_NS_TYPE_NET, kfc->ns_tag);
	kernfs_free_fs_context(fc);
	kfree(kfc);
}

__unsafe static __always_inline int
sysfs_fc_attach_kfc(struct fs_context *fc, struct kernfs_fs_context *_Owned kfc)
{
	struct ns_common *__safec_nullable ns;

	kfc->ns_tag = ns = kobj_ns_grab_current(KOBJ_NS_TYPE_NET);
	if (!sysfs_root) {
		kfree(kfc);
		return -ENODEV;
	}
	kfc->root = sysfs_root;
	kfc->magic = SYSFS_MAGIC;
	fc->fs_private = kfc;
	if (ns) {
		struct net *netns = to_net_ns(ns);

		put_user_ns(fc->user_ns);
		fc->user_ns = get_user_ns(netns->user_ns);
	}
	return 0;
}

__unsafe static __always_inline void
sysfs_sb_drop_ns(struct super_block *sb)
{
	struct ns_common *__safec_nullable ns =
		(struct ns_common *)kernfs_super_ns(sb);

	kernfs_kill_sb(sb);
	if (ns)
		kobj_ns_drop(KOBJ_NS_TYPE_NET, ns);
}

__unsafe static __always_inline struct kernfs_root *
sysfs_create_root(void)
{
	return kernfs_create_root(NULL, KERNFS_ROOT_EXTRA_OPEN_PERM_CHECK, NULL);
}

__unsafe static __always_inline void
sysfs_set_roots(struct kernfs_root *__safec_nullable root)
{
	sysfs_root = root;
	sysfs_root_kn = root ? kernfs_root_to_node(root) : NULL;
}

static void sysfs_fs_context_free(struct fs_context *fc)
{
	struct kernfs_fs_context *__safec_nullable kfc = sysfs_fc_kfc(fc);

	if (kfc)
		sysfs_fc_free_kfc(fc, kfc);
}

static const struct fs_context_operations sysfs_fs_context_ops = {
	.free		= sysfs_fs_context_free,
	.get_tree	= kernfs_get_tree,
};

static int sysfs_init_fs_context(struct fs_context *fc)
{
	struct kernfs_fs_context *_Owned __safec_nullable kfc;
	int err;

	if (!(fc->sb_flags & SB_KERNMOUNT)) {
		if (!kobj_ns_current_may_mount(KOBJ_NS_TYPE_NET))
			return -EPERM;
	}

	kfc = kzalloc_obj(struct kernfs_fs_context);
	if (!kfc)
		return -ENOMEM;

	err = sysfs_fc_attach_kfc(fc, kfc);
	if (err)
		return err;

	fc->ops = &sysfs_fs_context_ops;
	fc->global = true;
	return 0;
}

static void sysfs_kill_sb(struct super_block *sb)
{
	sysfs_sb_drop_ns(sb);
}

__unsafe static struct file_system_type sysfs_fs_type = {
	.name			= "sysfs",
	.init_fs_context	= sysfs_init_fs_context,
	.kill_sb		= sysfs_kill_sb,
	.fs_flags		= FS_USERNS_MOUNT | FS_USERNS_MOUNT_RESTRICTED,
};

int __init sysfs_init(void)
{
	struct kernfs_root *root;
	int err;

	root = sysfs_create_root();
	if (IS_ERR(root))
		return PTR_ERR(root);

	sysfs_set_roots(root);

	err = register_filesystem(&sysfs_fs_type);
	if (err) {
		kernfs_destroy_root(root);
		sysfs_set_roots(NULL);
		return err;
	}

	return 0;
}

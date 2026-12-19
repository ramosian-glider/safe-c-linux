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

static struct kernfs_root *__safec_nullable sysfs_root;
struct kernfs_node *__safec_nullable sysfs_root_kn;

static void sysfs_fs_context_free(struct fs_context *fc)
{
#ifdef __SAFE_C__
	struct kernfs_fs_context *__safec_nullable __single kfc;

	__unsafe {
		kfc = (struct kernfs_fs_context *__safec_nullable)fc->fs_private;
	}
#else
	struct kernfs_fs_context *kfc = fc->fs_private;
#endif

	if (kfc) {
		if (kfc->ns_tag)
			kobj_ns_drop(KOBJ_NS_TYPE_NET, kfc->ns_tag);
		kernfs_free_fs_context(fc);
		kfree(kfc);
	}
}

static const struct fs_context_operations sysfs_fs_context_ops = {
	.free		= sysfs_fs_context_free,
	.get_tree	= kernfs_get_tree,
};

static int sysfs_init_fs_context(struct fs_context *fc)
{
	struct kernfs_fs_context *kfc;
	struct ns_common *__safec_nullable ns;

	if (!(fc->sb_flags & SB_KERNMOUNT)) {
		if (!kobj_ns_current_may_mount(KOBJ_NS_TYPE_NET))
			return -EPERM;
	}

	kfc = kzalloc_obj(struct kernfs_fs_context);
	if (!kfc)
		return -ENOMEM;

	kfc->ns_tag = ns = kobj_ns_grab_current(KOBJ_NS_TYPE_NET);
	if (!sysfs_root) {
		kfree(kfc);
		return -ENODEV;
	}
	kfc->root = sysfs_root;
	kfc->magic = SYSFS_MAGIC;
	__unsafe {
		fc->fs_private = kfc;
	}
	fc->ops = &sysfs_fs_context_ops;
	if (ns) {
		struct net *netns = to_net_ns(ns);

		put_user_ns(fc->user_ns);
		fc->user_ns = get_user_ns(netns->user_ns);
	}
	fc->global = true;
	return 0;
}

static void sysfs_kill_sb(struct super_block *sb)
{
#ifdef __SAFE_C__
	struct ns_common *__safec_nullable ns;

	__unsafe {
		ns = (struct ns_common *)kernfs_super_ns(sb);
	}
#else
	struct ns_common *ns = (struct ns_common *)kernfs_super_ns(sb);
#endif

	kernfs_kill_sb(sb);
	if (ns)
		kobj_ns_drop(KOBJ_NS_TYPE_NET, ns);
}

static struct file_system_type sysfs_fs_type = {
	.name			= "sysfs",
	.init_fs_context	= sysfs_init_fs_context,
	.kill_sb		= sysfs_kill_sb,
	.fs_flags		= FS_USERNS_MOUNT | FS_USERNS_MOUNT_RESTRICTED,
};

int __init sysfs_init(void)
{
	struct kernfs_root *root;
	int err;

	__unsafe {
		root = kernfs_create_root(NULL, KERNFS_ROOT_EXTRA_OPEN_PERM_CHECK,
					  NULL);
	}
	if (IS_ERR(root))
		return PTR_ERR(root);

	sysfs_root = root;
	sysfs_root_kn = kernfs_root_to_node(root);

	err = register_filesystem(&sysfs_fs_type);
	if (err) {
		kernfs_destroy_root(root);
		sysfs_root = NULL;
		sysfs_root_kn = NULL;
		return err;
	}

	return 0;
}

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
#ifdef __SAFE_C__
struct safec_sysfs_root_kn_box {
	struct kernfs_node *_Unchecked __safec_nullable ptr;
};
__unsafe struct safec_sysfs_root_kn_box __safec_sysfs_root_kn_box;
__unsafe __asm__(".globl sysfs_root_kn\n\t.set sysfs_root_kn, __safec_sysfs_root_kn_box");
__ADDRESSABLE(__safec_sysfs_root_kn_box)
#define sysfs_root_kn (__safec_sysfs_root_kn_box.ptr)
#else
struct kernfs_node *__safec_nullable sysfs_root_kn;
#endif

__unsafe static __always_inline void
sysfs_fc_free_kfc(struct fs_context *fc)
{
	struct kernfs_fs_context *__single __safec_nullable kfc = fc->fs_private;

	if (!kfc)
		return;
	if (kfc->ns_tag)
		kobj_ns_drop(KOBJ_NS_TYPE_NET, kfc->ns_tag);
	kernfs_free_fs_context(fc);
	kfree(kfc);
}

__unsafe static __always_inline int
sysfs_fc_alloc_attach_kfc(struct fs_context *fc)
{
	struct kernfs_fs_context *__safec_nullable kfc;
	struct ns_common *__safec_nullable ns;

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

static __always_inline struct kernfs_root *
sysfs_create_root(void)
{
	__unsafe {
		return kernfs_create_root(NULL, KERNFS_ROOT_EXTRA_OPEN_PERM_CHECK, NULL);
	}
}

static __always_inline void
sysfs_set_roots(struct kernfs_root *__safec_nullable root)
{
	sysfs_root = root;
	sysfs_root_kn = root ? kernfs_root_to_node(root) : NULL;
}

static void sysfs_fs_context_free(struct fs_context *fc)
{
	sysfs_fc_free_kfc(fc);
}

static const struct fs_context_operations sysfs_fs_context_ops = {
	.free		= sysfs_fs_context_free,
	.get_tree	= kernfs_get_tree,
};

static int sysfs_init_fs_context(struct fs_context *fc)
{
	int err;

	if (!(fc->sb_flags & SB_KERNMOUNT)) {
		if (!kobj_ns_current_may_mount(KOBJ_NS_TYPE_NET))
			return -EPERM;
	}

	err = sysfs_fc_alloc_attach_kfc(fc);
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

__unsafe static __always_inline int __safec_sysfs_init_mount(void)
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

static __init int sysfs_init_mount(void)
{
	return __safec_sysfs_init_mount();
}

int __init sysfs_init(void)
{
	return sysfs_init_mount();
}

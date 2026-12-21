// SPDX-License-Identifier: GPL-2.0
/*
 * fs/sysfs/symlink.c - sysfs symlink implementation
 *
 * Copyright (c) 2001-3 Patrick Mochel
 * Copyright (c) 2007 SUSE Linux Products GmbH
 * Copyright (c) 2007 Tejun Heo <teheo@suse.de>
 *
 * Please see Documentation/filesystems/sysfs.rst for more information.
 */

#include <linux/fs.h>
#include <linux/module.h>
#include <linux/kobject.h>
#include <linux/mutex.h>
#include <linux/security.h>

#include "sysfs.h"

#ifdef __SAFE_C__
static __always_inline struct kernfs_node *__safec_nullable
__safec_symlink_kobj_sd(const struct kobject *kobj)
{
	__unsafe { return kobj->sd; }
}

__unsafe static __always_inline struct kernfs_node *_Unchecked __safec_nullable
__safec_symlink_root_kn(void)
{
	return sysfs_root_kn;
}

static __always_inline const struct ns_common *__safec_nullable
__safec_symlink_kn_ns(const struct kernfs_node *kn)
{
	__unsafe { return kn->ns; }
}

__unsafe static __always_inline long
__safec_symlink_kn_err(const struct kernfs_node *kn)
{
	return IS_ERR(kn) ? PTR_ERR(kn) : 0;
}

__unsafe static __always_inline bool
__safec_symlink_matches_target(const struct kernfs_node *kn,
			       const struct kobject *targ)
{
	return kn->symlink.target_kn->priv == targ;
}

__unsafe static __always_inline int
__safec_symlink_rename_and_put_ns(struct kernfs_node *_Unchecked kn,
				  struct kernfs_node *new_parent,
				  const char *new_name,
				  const struct ns_common *__safec_nullable new_ns)
{
	struct kernfs_node *k = __unsafe_forge_single(struct kernfs_node *, kn);
	int ret = kernfs_rename_ns(k, new_parent, new_name, new_ns);

	kernfs_put(k);
	return ret;
}
#endif

static int sysfs_do_create_link_sd(struct kernfs_node *parent,
				   struct kobject *target_kobj,
				   const char *name, int warn)
{
	struct kernfs_node *kn;
	struct kernfs_node *__safec_nullable target = NULL;

	if (WARN_ON(!name || !parent))
		return -EINVAL;

	/*
	 * We don't own @target_kobj and it may be removed at any time.
	 * Synchronize using sysfs_symlink_target_lock.  See
	 * sysfs_remove_dir() for details.
	 */
	spin_lock(&sysfs_symlink_target_lock);
#ifdef __SAFE_C__
	target = __safec_symlink_kobj_sd(target_kobj);
	if (target)
		kernfs_get(target);
#else
	if (target_kobj->sd) {
		target = target_kobj->sd;
		kernfs_get(target);
	}
#endif
	spin_unlock(&sysfs_symlink_target_lock);

	if (!target)
		return -ENOENT;

	kn = kernfs_create_link(parent, name, target);
	kernfs_put(target);

#ifdef __SAFE_C__
	{
		long err = __safec_symlink_kn_err(kn);

		if (!err)
			return 0;

		if (warn && err == -EEXIST)
			sysfs_warn_dup(parent, name);
		return err;
	}
#else
	if (!IS_ERR(kn))
		return 0;

	if (warn && PTR_ERR(kn) == -EEXIST)
		sysfs_warn_dup(parent, name);
	return PTR_ERR(kn);
#endif
}

/**
 *	sysfs_create_link_sd - create symlink to a given object.
 *	@kn:		directory we're creating the link in.
 *	@target:	object we're pointing to.
 *	@name:		name of the symlink.
 */
int sysfs_create_link_sd(struct kernfs_node *kn, struct kobject *target,
			 const char *name)
{
	return sysfs_do_create_link_sd(kn, target, name, 1);
}

static int sysfs_do_create_link(struct kobject *kobj, struct kobject *target,
				const char *name, int warn)
{
	struct kernfs_node *__safec_nullable parent = NULL;

#ifdef __SAFE_C__
	if (!kobj)
		__unsafe { parent = __safec_symlink_root_kn(); }
	else
		parent = __safec_symlink_kobj_sd(kobj);
#else
	if (!kobj)
		__unsafe { parent = sysfs_root_kn; }
	else
		parent = kobj->sd;
#endif

	if (!parent)
		return -EFAULT;

	return sysfs_do_create_link_sd(parent, target, name, warn);
}

/**
 *	sysfs_create_link - create symlink between two objects.
 *	@kobj:	object whose directory we're creating the link in.
 *	@target:	object we're pointing to.
 *	@name:		name of the symlink.
 */
int sysfs_create_link(struct kobject *kobj, struct kobject *target,
		      const char *name)
{
	return sysfs_do_create_link(kobj, target, name, 1);
}
EXPORT_SYMBOL_GPL(sysfs_create_link);

/**
 *	sysfs_create_link_nowarn - create symlink between two objects.
 *	@kobj:	object whose directory we're creating the link in.
 *	@target:	object we're pointing to.
 *	@name:		name of the symlink.
 *
 *	This function does the same as sysfs_create_link(), but it
 *	doesn't warn if the link already exists.
 */
int sysfs_create_link_nowarn(struct kobject *kobj, struct kobject *target,
			     const char *name)
{
	return sysfs_do_create_link(kobj, target, name, 0);
}
EXPORT_SYMBOL_GPL(sysfs_create_link_nowarn);

/**
 *	sysfs_delete_link - remove symlink in object's directory.
 *	@kobj:	object we're acting for.
 *	@targ:	object we're pointing to.
 *	@name:	name of the symlink to remove.
 *
 *	Unlike sysfs_remove_link sysfs_delete_link has enough information
 *	to successfully delete symlinks in tagged directories.
 */
void sysfs_delete_link(struct kobject *kobj, struct kobject *targ,
			const char *name)
{
	const struct ns_common *__safec_nullable ns = NULL;
#ifdef __SAFE_C__
	struct kernfs_node *__safec_nullable sd = __safec_symlink_kobj_sd(kobj);
	struct kernfs_node *__safec_nullable targ_sd;

	/*
	 * We don't own @target and it may be removed at any time.
	 * Synchronize using sysfs_symlink_target_lock.  See
	 * sysfs_remove_dir() for details.
	 */
	spin_lock(&sysfs_symlink_target_lock);
	targ_sd = __safec_symlink_kobj_sd(targ);
	if (targ_sd && sd && kernfs_ns_enabled(sd))
		ns = __safec_symlink_kn_ns(targ_sd);
	spin_unlock(&sysfs_symlink_target_lock);
	if (sd)
		kernfs_remove_by_name_ns(sd, name, ns);
#else
	struct kernfs_node *__safec_nullable sd = kobj->sd;
	struct kernfs_node *__safec_nullable targ_sd;

	/*
	 * We don't own @target and it may be removed at any time.
	 * Synchronize using sysfs_symlink_target_lock.  See
	 * sysfs_remove_dir() for details.
	 */
	spin_lock(&sysfs_symlink_target_lock);
	targ_sd = targ->sd;
	if (targ_sd && sd && kernfs_ns_enabled(sd))
		ns = targ_sd->ns;
	spin_unlock(&sysfs_symlink_target_lock);
	if (sd)
		kernfs_remove_by_name_ns(sd, name, ns);
#endif
}

/**
 *	sysfs_remove_link - remove symlink in object's directory.
 *	@kobj:	object we're acting for.
 *	@name:	name of the symlink to remove.
 */
void sysfs_remove_link(struct kobject *kobj, const char *name)
{
	struct kernfs_node *__safec_nullable parent = NULL;

#ifdef __SAFE_C__
	if (!kobj)
		__unsafe { parent = __safec_symlink_root_kn(); }
	else
		parent = __safec_symlink_kobj_sd(kobj);
#else
	if (!kobj)
		__unsafe { parent = sysfs_root_kn; }
	else
		parent = kobj->sd;
#endif

	if (!parent)
		return;

	kernfs_remove_by_name(parent, name);
}
EXPORT_SYMBOL_GPL(sysfs_remove_link);

/**
 *	sysfs_rename_link_ns - rename symlink in object's directory.
 *	@kobj:	object we're acting for.
 *	@targ:	object we're pointing to.
 *	@old:	previous name of the symlink.
 *	@new:	new name of the symlink.
 *	@new_ns: new namespace of the symlink.
 *
 *	A helper function for the common rename symlink idiom.
 */
int sysfs_rename_link_ns(struct kobject *kobj, struct kobject *targ,
			 const char *old, const char *new,
			 const struct ns_common *__safec_nullable new_ns)
{
	struct kernfs_node *__safec_nullable parent;
	struct kernfs_node *__safec_nullable kn = NULL;
	const struct ns_common *__safec_nullable old_ns = NULL;
	int result;

#ifdef __SAFE_C__
	if (!kobj)
		__unsafe { parent = __safec_symlink_root_kn(); }
	else
		parent = __safec_symlink_kobj_sd(kobj);
#else
	if (!kobj)
		__unsafe { parent = sysfs_root_kn; }
	else
		parent = kobj->sd;
#endif

	if (!parent)
		return -ENOENT;

#ifdef __SAFE_C__
	{
		struct kernfs_node *__safec_nullable targ_sd = __safec_symlink_kobj_sd(targ);

		if (targ_sd)
			old_ns = __safec_symlink_kn_ns(targ_sd);
	}
#else
	if (targ->sd)
		old_ns = targ->sd->ns;
#endif

	result = -ENOENT;
	kn = kernfs_find_and_get_ns(parent, old, old_ns);
	if (!kn)
		goto out;

	result = -EINVAL;
	if (kernfs_type(kn) != KERNFS_LINK)
		goto out;
#ifdef __SAFE_C__
	if (!__safec_symlink_matches_target(kn, targ))
		goto out;
#else
	__unsafe {
		if (kn->symlink.target_kn->priv != targ)
			goto out;
	}
#endif

#ifdef __SAFE_C__
	return __safec_symlink_rename_and_put_ns(kn, parent, new, new_ns);
#else
	result = kernfs_rename_ns(kn, parent, new, new_ns);
#endif

out:
	if (kn)
		kernfs_put(kn);
	return result;
}
EXPORT_SYMBOL_GPL(sysfs_rename_link_ns);

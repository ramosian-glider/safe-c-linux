// SPDX-License-Identifier: GPL-2.0
/*
 * fs/sysfs/group.c - Operations for adding/removing multiple files at once.
 *
 * Copyright (c) 2003 Patrick Mochel
 * Copyright (c) 2003 Open Source Development Lab
 * Copyright (c) 2013 Greg Kroah-Hartman
 * Copyright (c) 2013 The Linux Foundation
 */

#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/dcache.h>
#include <linux/namei.h>
#include <linux/err.h>
#include <linux/fs.h>
#include "sysfs.h"


static __always_inline struct kernfs_node *__safec_nullable
__safec_group_kobj_sd(const struct kobject *kobj)
{
	__unsafe { return kobj->sd; }
}

__unsafe static __always_inline const char *__safec_nullable
__safec_group_name(const struct attribute_group *grp)
{
	return grp->name;
}

__unsafe static __always_inline bool
__safec_group_has_attrs(const struct attribute_group *grp)
{
	return grp->attrs || grp->bin_attrs;
}

__unsafe static int sysfs_group_attrs_change_owner(struct kobject *kobj,
						   struct kernfs_node *grp_kn,
						   const struct attribute_group *grp,
						   struct iattr *newattrs);

__unsafe static __always_inline int
__safec_group_change_owner_work(struct kobject *kobj,
				const struct attribute_group *grp,
				const char *__safec_nullable gname,
				kuid_t kuid, kgid_t kgid)
{
	struct kernfs_node *__safec_nullable sd = kobj->sd;
	struct kernfs_node *__safec_nullable grp_kn;
	struct iattr newattrs = {
		.ia_valid = ATTR_UID | ATTR_GID,
		.ia_uid = kuid,
		.ia_gid = kgid,
	};
	int error;

	if (!sd)
		return -EINVAL;

	if (gname) {
		grp_kn = kernfs_find_and_get(sd, gname);
	} else {
		kernfs_get(sd);
		grp_kn = sd;
	}
	if (!grp_kn)
		return -ENOENT;

	error = kernfs_setattr(grp_kn, &newattrs);
	if (!error)
		error = sysfs_group_attrs_change_owner(kobj, grp_kn, grp, &newattrs);

	kernfs_put(grp_kn);
	return error;
}

__unsafe static __always_inline struct kernfs_node *
__safec_group_create_dir(struct kobject *kobj, const char *name,
			 umode_t mode, kuid_t uid, kgid_t gid)
{
	struct kernfs_node *kn = kernfs_create_dir_ns(kobj->sd, name, mode,
						      uid, gid, kobj, NULL);

	if (IS_ERR(kn) && PTR_ERR(kn) == -EEXIST)
		sysfs_warn_dup(kobj->sd, name);
	return kn;
}

__unsafe static __always_inline long
__safec_group_kn_err(const struct kernfs_node *__safec_nullable kn)
{
	return IS_ERR(kn) ? PTR_ERR(kn) : 0;
}

__unsafe static void remove_files(struct kernfs_node *parent,
				  const struct attribute_group *grp)
{
	struct attribute *const *__unsafe_indexable attr;
	const struct bin_attribute *const *__unsafe_indexable bin_attr;

	if (grp->attrs)
		for (attr = grp->attrs; *attr; attr++)
			kernfs_remove_by_name(parent, (*attr)->name);
	if (grp->bin_attrs)
		for (bin_attr = grp->bin_attrs; *bin_attr; bin_attr++)
			kernfs_remove_by_name(parent, (*bin_attr)->attr.name);
}

__unsafe static umode_t __first_visible(const struct attribute_group *grp,
					struct kobject *kobj)
{
	if (grp->attrs && grp->attrs[0] && grp->is_visible)
		return grp->is_visible(kobj, grp->attrs[0], 0);

	if (grp->attrs && grp->attrs[0] && grp->is_visible_const)
		return grp->is_visible_const(kobj, grp->attrs[0], 0);

	if (grp->bin_attrs && grp->bin_attrs[0] && grp->is_bin_visible)
		return grp->is_bin_visible(kobj, grp->bin_attrs[0], 0);

	return 0;
}

__unsafe static int create_files(struct kernfs_node *parent,
				 kuid_t uid, kgid_t gid,
				 const struct attribute_group *grp, int update)
{
	struct kobject *__single kobj = parent->priv;
	int error = 0, i;
	struct attribute *const *__unsafe_indexable attr;
	const struct bin_attribute *const *__unsafe_indexable bin_attr;

	if (grp->attrs) {
		for (i = 0, attr = grp->attrs; *attr && !error; i++, attr++) {
			umode_t mode = (*attr)->mode;

			if (update)
				kernfs_remove_by_name(parent, (*attr)->name);
			if (grp->is_visible || grp->is_visible_const) {
				if (grp->is_visible)
					mode = grp->is_visible(kobj, *attr, i);
				else
					mode = grp->is_visible_const(kobj, *attr, i);
				mode &= ~SYSFS_GROUP_INVISIBLE;
				if (!mode)
					continue;
			}

			WARN(mode & ~(SYSFS_PREALLOC | 0664),
			     "Attribute %s: Invalid permissions 0%o\n",
			     (*attr)->name, mode);

			mode &= SYSFS_PREALLOC | 0664;
			error = sysfs_add_file_mode_ns(parent, *attr, mode, uid,
						       gid, NULL);
			if (unlikely(error))
				break;
		}
		if (error) {
			remove_files(parent, grp);
			goto exit;
		}
	}

	if (grp->bin_attrs) {
		for (i = 0, bin_attr = grp->bin_attrs; *bin_attr; i++, bin_attr++) {
			umode_t mode = (*bin_attr)->attr.mode;
			size_t size = (*bin_attr)->size;

			if (update)
				kernfs_remove_by_name(parent,
						(*bin_attr)->attr.name);
			if (grp->is_bin_visible) {
				mode = grp->is_bin_visible(kobj, *bin_attr, i);
				mode &= ~SYSFS_GROUP_INVISIBLE;
				if (!mode)
					continue;
			}
			if (grp->bin_size)
				size = grp->bin_size(kobj, *bin_attr, i);

			WARN(mode & ~(SYSFS_PREALLOC | 0664),
			     "Attribute %s: Invalid permissions 0%o\n",
			     (*bin_attr)->attr.name, mode);

			mode &= SYSFS_PREALLOC | 0664;
			error = sysfs_add_bin_file_mode_ns(parent, *bin_attr,
							   mode, size, uid, gid,
							   NULL);
			if (error)
				break;
		}
		if (error)
			remove_files(parent, grp);
	}
exit:
	return error;
}


static int internal_create_group(struct kobject *kobj, int update,
				 const struct attribute_group *grp)
{
	struct kernfs_node *__safec_nullable kn = NULL;
	struct kernfs_node *__safec_nullable sd;
	kuid_t uid;
	kgid_t gid;
	int error;
	bool has_attrs;

	sd = kobj ? __safec_group_kobj_sd(kobj) : NULL;
	if (WARN_ON(!kobj || (!update && !sd)))
		return -EINVAL;

	/* Updates may happen before the object has been instantiated */
	if (unlikely(!sd))
		return -EINVAL;

	has_attrs = __safec_group_has_attrs(grp);
	if (!has_attrs) {
		const char *__safec_nullable gname = __safec_group_name(grp);

		pr_debug("sysfs: (bin_)attrs not set by subsystem for group: %s/%s, skipping\n",
			 kobj->name ? : "<NULL>", gname ?: "");
		return 0;
	}

	kobject_get_ownership(kobj, &uid, &gid);
	{
		const char *__safec_nullable gname = __safec_group_name(grp);

		if (gname) {
			umode_t mode = __first_visible(grp, kobj);
			struct kernfs_node *__safec_nullable cur_sd = __safec_group_kobj_sd(kobj);

			if (!cur_sd)
				return -EINVAL;

			if (mode & SYSFS_GROUP_INVISIBLE)
				mode = 0;
			else
				mode = S_IRWXU | S_IRUGO | S_IXUGO;

			if (update) {
				kn = kernfs_find_and_get(cur_sd, gname);
				if (!kn) {
					pr_debug("attr grp %s/%s not created yet\n",
						 kobj->name ? : "<NULL>", gname);
					/* may have been invisible prior to this update */
					update = 0;
				} else if (!mode) {
					kernfs_put(kn);
					sysfs_remove_group(kobj, grp);
					return 0;
				}
			}

			if (!update) {
				long err;

				if (!mode)
					return 0;
#ifdef __SAFE_C__
				kn = __safec_group_create_dir(kobj, gname, mode,
							      uid, gid);
				err = __safec_group_kn_err(kn);
				if (err)
					return err;
#else
				kn = kernfs_create_dir_ns(cur_sd, gname, mode,
							  uid, gid, kobj, NULL);
				err = __safec_group_kn_err(kn);
				if (err) {
					if (err == -EEXIST)
						sysfs_warn_dup(cur_sd, gname);
					return err;
				}
#endif
			}
		} else {
			kn = sd;
		}
	}

	if (!kn)
		return -ENOENT;

	kernfs_get(kn);
	error = create_files(kn, uid, gid, grp, update);
	if (error) {
		if (__safec_group_name(grp) && !update)
			kernfs_remove(kn);
	}
	kernfs_put(kn);

	if (__safec_group_name(grp) && update)
		kernfs_put(kn);

	return error;
}

/**
 * sysfs_create_group - given a directory kobject, create an attribute group
 * @kobj:	The kobject to create the group on
 * @grp:	The attribute group to create
 *
 * This function creates a group for the first time.  It will explicitly
 * warn and error if any of the attribute files being created already exist.
 *
 * Returns 0 on success or error code on failure.
 */
int sysfs_create_group(struct kobject *kobj,
		       const struct attribute_group *grp)
{
	return internal_create_group(kobj, 0, grp);
}
EXPORT_SYMBOL_GPL(sysfs_create_group);

__unsafe static int internal_create_groups(struct kobject *kobj, int update,
					   const struct attribute_group *_Unchecked const *__safec_nullable groups)
{
	int error = 0;
	int i;

	if (!groups)
		return 0;

#ifdef __SAFE_C__
	{
		const struct attribute_group *const *__unsafe_indexable g =
			(const struct attribute_group *const *__unsafe_indexable)groups;

		for (i = 0; g[i]; i++) {
			error = internal_create_group(kobj, update, g[i]);
			if (error) {
				while (--i >= 0)
					sysfs_remove_group(kobj, g[i]);
				break;
			}
		}
	}
#else
	for (i = 0; groups[i]; i++) {
		error = internal_create_group(kobj, update, groups[i]);
		if (error) {
			while (--i >= 0)
				sysfs_remove_group(kobj, groups[i]);
			break;
		}
	}
#endif
	return error;
}

/**
 * sysfs_create_groups - given a directory kobject, create a bunch of attribute groups
 * @kobj:	The kobject to create the group on
 * @groups:	The attribute groups to create, NULL terminated
 *
 * This function creates a bunch of attribute groups.  If an error occurs when
 * creating a group, all previously created groups will be removed, unwinding
 * everything back to the original state when this function was called.
 * It will explicitly warn and error if any of the attribute files being
 * created already exist.
 *
 * Returns 0 on success or error code from sysfs_create_group on failure.
 */
int sysfs_create_groups(struct kobject *kobj,
			const struct attribute_group *_Unchecked const *__safec_nullable groups)
{
	return internal_create_groups(kobj, 0, groups);
}
EXPORT_SYMBOL_GPL(sysfs_create_groups);

/**
 * sysfs_update_groups - given a directory kobject, create a bunch of attribute groups
 * @kobj:	The kobject to update the group on
 * @groups:	The attribute groups to update, NULL terminated
 *
 * This function update a bunch of attribute groups.  If an error occurs when
 * updating a group, all previously updated groups will be removed together
 * with already existing (not updated) attributes.
 *
 * Returns 0 on success or error code from sysfs_update_group on failure.
 */
int sysfs_update_groups(struct kobject *kobj,
			const struct attribute_group *_Unchecked const *__safec_nullable groups)
{
	return internal_create_groups(kobj, 1, groups);
}
EXPORT_SYMBOL_GPL(sysfs_update_groups);

/**
 * sysfs_update_group - given a directory kobject, update an attribute group
 * @kobj:	The kobject to update the group on
 * @grp:	The attribute group to update
 *
 * This function updates an attribute group.  Unlike
 * sysfs_create_group(), it will explicitly not warn or error if any
 * of the attribute files being created already exist.  Furthermore,
 * if the visibility of the files has changed through the is_visible()
 * callback, it will update the permissions and add or remove the
 * relevant files. Changing a group's name (subdirectory name under
 * kobj's directory in sysfs) is not allowed.
 *
 * The primary use for this function is to call it after making a change
 * that affects group visibility.
 *
 * Returns 0 on success or error code on failure.
 */
int sysfs_update_group(struct kobject *kobj,
		       const struct attribute_group *grp)
{
	return internal_create_group(kobj, 1, grp);
}
EXPORT_SYMBOL_GPL(sysfs_update_group);

/**
 * sysfs_remove_group: remove a group from a kobject
 * @kobj:	kobject to remove the group from
 * @grp:	group to remove
 *
 * This function removes a group of attributes from a kobject.  The attributes
 * previously have to have been created for this group, otherwise it will fail.
 */
void sysfs_remove_group(struct kobject *kobj,
			const struct attribute_group *grp)
{
	struct kernfs_node *__safec_nullable parent = __safec_group_kobj_sd(kobj);
	struct kernfs_node *__safec_nullable kn;

	const char *__safec_nullable gname = __safec_group_name(grp);

	if (!parent)
		return;

	if (gname) {
		kn = kernfs_find_and_get(parent, gname);
		if (!kn) {
			pr_debug("sysfs group '%s' not found for kobject '%s'\n",
				 gname, kobject_name(kobj) ? : "<NULL>");
			return;
		}
	} else {
		kn = parent;
		kernfs_get(kn);
	}

	remove_files(kn, grp);
	if (gname)
		kernfs_remove(kn);

	kernfs_put(kn);
}
EXPORT_SYMBOL_GPL(sysfs_remove_group);

/**
 * sysfs_remove_groups - remove a list of groups
 *
 * @kobj:	The kobject for the groups to be removed from
 * @groups:	NULL terminated list of groups to be removed
 *
 * If groups is not NULL, remove the specified groups from the kobject.
 */
__unsafe static __always_inline void
__safec_sysfs_remove_groups(struct kobject *kobj,
			    const struct attribute_group *_Unchecked const *groups)
{
	const struct attribute_group *const *__unsafe_indexable g =
		(const struct attribute_group *const *__unsafe_indexable)groups;
	int i;

	for (i = 0; g[i]; i++)
		sysfs_remove_group(kobj, g[i]);
}

void sysfs_remove_groups(struct kobject *kobj,
			 const struct attribute_group *_Unchecked const *__safec_nullable groups)
{
	if (!groups)
		return;
#ifdef __SAFE_C__
	__safec_sysfs_remove_groups(kobj, groups);
#else
	for (int i = 0; groups[i]; i++)
		sysfs_remove_group(kobj, groups[i]);
#endif
}
EXPORT_SYMBOL_GPL(sysfs_remove_groups);

/**
 * sysfs_merge_group - merge files into a pre-existing named attribute group.
 * @kobj:	The kobject containing the group.
 * @grp:	The files to create and the attribute group they belong to.
 *
 * This function returns an error if the group doesn't exist, the .name field is
 * NULL or any of the files already exist in that group, in which case none of
 * the new files are created.
 */
int sysfs_merge_group(struct kobject *kobj,
		       const struct attribute_group *grp);
__unsafe static __always_inline int
__safec_sysfs_merge_group_attrs(struct kernfs_node *parent,
				const struct attribute_group *grp,
				kuid_t uid, kgid_t gid)
{
	struct attribute *const *__unsafe_indexable attr;
	int error = 0, i;

	for ((i = 0, attr = grp->attrs); *attr && !error; (++i, ++attr))
		error = sysfs_add_file_mode_ns(parent, *attr, (*attr)->mode,
					       uid, gid, NULL);
	if (error) {
		while (--i >= 0)
			kernfs_remove_by_name(parent, (*--attr)->name);
	}
	return error;
}

int sysfs_merge_group(struct kobject *kobj,
		       const struct attribute_group *grp)
{
	struct kernfs_node *__safec_nullable sd;
	struct kernfs_node *__safec_nullable parent;
	kuid_t uid;
	kgid_t gid;
	int error = 0;

	const char *__safec_nullable gname = __safec_group_name(grp);

	if (!gname)
		return -ENOENT;

	sd = __safec_group_kobj_sd(kobj);
	if (!sd)
		return -ENOENT;

	parent = kernfs_find_and_get(sd, gname);
	if (!parent)
		return -ENOENT;

	kobject_get_ownership(kobj, &uid, &gid);

	error = __safec_sysfs_merge_group_attrs(parent, grp, uid, gid);
	kernfs_put(parent);

	return error;
}
EXPORT_SYMBOL_GPL(sysfs_merge_group);

/**
 * sysfs_unmerge_group - remove files from a pre-existing named attribute group.
 * @kobj:	The kobject containing the group.
 * @grp:	The files to remove and the attribute group they belong to.
 */
__unsafe static __always_inline void
__safec_sysfs_unmerge_group_attrs(struct kernfs_node *parent,
				  const struct attribute_group *grp)
{
	struct attribute *const *__unsafe_indexable a;

	for (a = grp->attrs; *a; ++a)
		kernfs_remove_by_name(parent, (*a)->name);
}

void sysfs_unmerge_group(struct kobject *kobj,
		       const struct attribute_group *grp)
{
	struct kernfs_node *__safec_nullable sd;
	struct kernfs_node *__safec_nullable parent;

	const char *__safec_nullable gname = __safec_group_name(grp);

	if (!gname)
		return;

	sd = __safec_group_kobj_sd(kobj);
	if (!sd)
		return;

	parent = kernfs_find_and_get(sd, gname);
	if (parent) {
		__safec_sysfs_unmerge_group_attrs(parent, grp);
		kernfs_put(parent);
	}
}
EXPORT_SYMBOL_GPL(sysfs_unmerge_group);

/**
 * sysfs_add_link_to_group - add a symlink to an attribute group.
 * @kobj:	The kobject containing the group.
 * @group_name:	The name of the group.
 * @target:	The target kobject of the symlink to create.
 * @link_name:	The name of the symlink to create.
 */
int sysfs_add_link_to_group(struct kobject *kobj, const char *group_name,
			    struct kobject *target, const char *link_name)
{
	struct kernfs_node *__safec_nullable sd = __safec_group_kobj_sd(kobj);
	struct kernfs_node *__safec_nullable parent;
	int error = 0;

	if (!sd)
		return -ENOENT;

	parent = kernfs_find_and_get(sd, group_name);
	if (!parent)
		return -ENOENT;

	error = sysfs_create_link_sd(parent, target, link_name);
	kernfs_put(parent);

	return error;
}
EXPORT_SYMBOL_GPL(sysfs_add_link_to_group);

/**
 * sysfs_remove_link_from_group - remove a symlink from an attribute group.
 * @kobj:	The kobject containing the group.
 * @group_name:	The name of the group.
 * @link_name:	The name of the symlink to remove.
 */
void sysfs_remove_link_from_group(struct kobject *kobj, const char *group_name,
				  const char *link_name)
{
	struct kernfs_node *__safec_nullable sd = __safec_group_kobj_sd(kobj);
	struct kernfs_node *__safec_nullable parent;

	if (!sd)
		return;

	parent = kernfs_find_and_get(sd, group_name);
	if (parent) {
		kernfs_remove_by_name(parent, link_name);
		kernfs_put(parent);
	}
}
EXPORT_SYMBOL_GPL(sysfs_remove_link_from_group);

/**
 * compat_only_sysfs_link_entry_to_kobj - add a symlink to a kobject pointing
 * to a group or an attribute
 * @kobj:		The kobject containing the group.
 * @target_kobj:	The target kobject.
 * @target_name:	The name of the target group or attribute.
 * @symlink_name:	The name of the symlink file (target_name will be
 *			considered if symlink_name is NULL).
 */
int compat_only_sysfs_link_entry_to_kobj(struct kobject *kobj,
					 struct kobject *target_kobj,
					 const char *target_name,
					 const char *symlink_name)
{
	struct kernfs_node *__safec_nullable sd = __safec_group_kobj_sd(kobj);
	struct kernfs_node *__safec_nullable target;
	struct kernfs_node *entry;
	struct kernfs_node *link;
	long err;

	if (!sd)
		return -ENOENT;

	/*
	 * We don't own @target_kobj and it may be removed at any time.
	 * Synchronize using sysfs_symlink_target_lock. See sysfs_remove_dir()
	 * for details.
	 */
	spin_lock(&sysfs_symlink_target_lock);
	target = __safec_group_kobj_sd(target_kobj);
	if (target)
		kernfs_get(target);
	spin_unlock(&sysfs_symlink_target_lock);
	if (!target)
		return -ENOENT;

	entry = kernfs_find_and_get(target, target_name);
	if (!entry) {
		kernfs_put(target);
		return -ENOENT;
	}

	if (symlink_name) {
		link = kernfs_create_link(sd, symlink_name, entry);
		err = __safec_group_kn_err(link);
		if (err == -EEXIST)
			sysfs_warn_dup(sd, symlink_name);
	} else {
		link = kernfs_create_link(sd, target_name, entry);
		err = __safec_group_kn_err(link);
		if (err == -EEXIST)
			sysfs_warn_dup(sd, target_name);
	}

	kernfs_put(entry);
	kernfs_put(target);
	return err;
}
EXPORT_SYMBOL_GPL(compat_only_sysfs_link_entry_to_kobj);

__unsafe static int sysfs_group_attrs_change_owner(struct kobject *kobj,
						   struct kernfs_node *grp_kn,
						   const struct attribute_group *grp,
						   struct iattr *newattrs)
{
	struct kernfs_node *kn;
	int error, i;
	umode_t mode;

	if (grp->attrs) {
		struct attribute *const *__unsafe_indexable attr;

		for (i = 0, attr = grp->attrs; *attr; i++, attr++) {
			if (grp->is_visible || grp->is_visible_const) {
				if (grp->is_visible)
					mode = grp->is_visible(kobj, *attr, i);
				else
					mode = grp->is_visible_const(kobj, *attr, i);
				if (mode & SYSFS_GROUP_INVISIBLE)
					break;
				if (!mode)
					continue;
			}
			kn = kernfs_find_and_get(grp_kn, (*attr)->name);
			if (!kn)
				return -ENOENT;

			error = kernfs_setattr(kn, newattrs);
			kernfs_put(kn);
			if (error)
				return error;
		}
	}

	if (grp->bin_attrs) {
		const struct bin_attribute *const *__unsafe_indexable bin_attr;

		for (i = 0, bin_attr = grp->bin_attrs; *bin_attr; i++, bin_attr++) {
			if (grp->is_bin_visible) {
				mode = grp->is_bin_visible(kobj, *bin_attr, i);
				if (mode & SYSFS_GROUP_INVISIBLE)
					break;
				if (!mode)
					continue;
			}
			kn = kernfs_find_and_get(grp_kn, (*bin_attr)->attr.name);
			if (!kn)
				return -ENOENT;

			error = kernfs_setattr(kn, newattrs);
			kernfs_put(kn);
			if (error)
				return error;
		}
	}

	return 0;
}

/**
 * sysfs_group_change_owner - change owner of an attribute group.
 * @kobj:	The kobject containing the group.
 * @grp:	The attribute group.
 * @kuid:	new owner's kuid
 * @kgid:	new owner's kgid
 *
 * Returns 0 on success or error code on failure.
 */
int sysfs_group_change_owner(struct kobject *kobj,
			     const struct attribute_group *grp, kuid_t kuid,
			     kgid_t kgid)
{
#ifdef __SAFE_C__
	const char *__safec_nullable gname = __safec_group_name(grp);

	if (!kobj->state_in_sysfs)
		return -EINVAL;

	return __safec_group_change_owner_work(kobj, grp, gname, kuid, kgid);
#else
	struct kernfs_node *sd = kobj->sd;
	struct kernfs_node *grp_kn;
	int error;
	struct iattr newattrs = {
		.ia_valid = ATTR_UID | ATTR_GID,
		.ia_uid = kuid,
		.ia_gid = kgid,
	};

	if (!kobj->state_in_sysfs || !sd)
		return -EINVAL;

	if (grp->name) {
		grp_kn = kernfs_find_and_get(sd, grp->name);
	} else {
		kernfs_get(sd);
		grp_kn = sd;
	}
	if (!grp_kn)
		return -ENOENT;

	error = kernfs_setattr(grp_kn, &newattrs);
	if (!error)
		error = sysfs_group_attrs_change_owner(kobj, grp_kn, grp, &newattrs);

	kernfs_put(grp_kn);

	return error;
#endif
}
EXPORT_SYMBOL_GPL(sysfs_group_change_owner);

/**
 * sysfs_groups_change_owner - change owner of a set of attribute groups.
 * @kobj:	The kobject containing the groups.
 * @groups:	The attribute groups.
 * @kuid:	new owner's kuid
 * @kgid:	new owner's kgid
 *
 * Returns 0 on success or error code on failure.
 */
__unsafe static __always_inline int
__safec_sysfs_groups_change_owner(struct kobject *kobj,
				  const struct attribute_group *_Unchecked const *groups,
				  kuid_t kuid, kgid_t kgid)
{
	const struct attribute_group *const *__unsafe_indexable g =
		(const struct attribute_group *const *__unsafe_indexable)groups;
	int error = 0, i;

	for (i = 0; g[i]; i++) {
		error = sysfs_group_change_owner(kobj, g[i], kuid, kgid);
		if (error)
			break;
	}
	return error;
}

int sysfs_groups_change_owner(struct kobject *kobj,
			      const struct attribute_group *_Unchecked const *__safec_nullable groups,
			      kuid_t kuid, kgid_t kgid)
{
	int error = 0;

	if (!kobj->state_in_sysfs)
		return -EINVAL;

	if (!groups)
		return 0;

#ifdef __SAFE_C__
	error = __safec_sysfs_groups_change_owner(kobj, groups, kuid, kgid);
#else
	for (int i = 0; groups[i]; i++) {
		error = sysfs_group_change_owner(kobj, groups[i], kuid, kgid);
		if (error)
			break;
	}
#endif

	return error;
}
EXPORT_SYMBOL_GPL(sysfs_groups_change_owner);

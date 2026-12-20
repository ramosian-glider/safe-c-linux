// SPDX-License-Identifier: GPL-2.0
/*
 * kobject.c - library routines for handling generic kernel objects
 *
 * Copyright (c) 2002-2003 Patrick Mochel <mochel@osdl.org>
 * Copyright (c) 2006-2007 Greg Kroah-Hartman <greg@kroah.com>
 * Copyright (c) 2006-2007 Novell Inc.
 *
 * Please see the file Documentation/core-api/kobject.rst for critical information
 * about using the kobject interface.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kobject.h>
#include <linux/string.h>
#include <linux/export.h>
#include <linux/stat.h>
#include <linux/slab.h>
#include <linux/random.h>

__unsafe static inline const struct ns_common *__safec_nullable
kobj_type_namespace(const struct kobject *kobj, const struct kobj_type *ktype)
{
	return ktype->namespace ? ktype->namespace(kobj) : NULL;
}

__unsafe static inline void
kobj_type_get_ownership(const struct kobj_type *ktype,
			const struct kobject *kobj, kuid_t *uid, kgid_t *gid)
{
	if (ktype->get_ownership)
		ktype->get_ownership(kobj, uid, gid);
}

static inline struct kobject *__safec_nullable
kobj_get_parent(struct kobject *kobj)
{
	__unsafe { return kobj->parent; }
}

static inline const struct kobject *__safec_nullable
kobj_get_parent_const(const struct kobject *kobj)
{
	__unsafe { return kobj->parent; }
}

static inline const char *__safec_null_terminated __safec_nullable
kobj_get_name(const struct kobject *kobj)
{
	__unsafe { return kobj->name; }
}

__unsafe static inline int
kobj_sysfs_create_dir_ns(struct kobject *kobj)
{
	return sysfs_create_dir_ns(kobj, kobject_namespace(kobj));
}

__unsafe static inline int
kobj_sysfs_create_groups(struct kobject *kobj)
{
	const struct kobj_type *__safec_nullable ktype = get_ktype(kobj);

	return ktype ? sysfs_create_groups(kobj, ktype->default_groups) : 0;
}

__unsafe static inline void
kobj_free_owned_str(char *_Owned __safec_nullable __null_terminated s)
{
	if (s)
		kfree(__null_terminated_to_indexable(s));
}

static inline struct kobject *_Unchecked __safec_nullable
kobj_get_unchecked(struct kobject *_Unchecked __safec_nullable kobj)
{
	__unsafe { return kobject_get(kobj); }
}

static inline struct kobject *_Unchecked __safec_nullable
kobj_kset_get_unchecked(struct kset *_Unchecked kset)
{
	__unsafe { return kobject_get(&kset->kobj); }
}

static inline void
kobj_log_add_internal(const struct kobject *kobj,
		      const struct kobject *_Unchecked __safec_nullable parent,
		      struct kset *_Unchecked __safec_nullable kset)
{
	__unsafe {
		pr_debug("'%s' (%p): kobject_add_internal: parent: '%s', set: '%s'\n",
			 kobject_name(kobj) ? : "<NULL>", kobj,
			 parent ? (kobject_name(parent) ? : "<NULL>") : "<NULL>",
			 kset ? (kobject_name(&kset->kobj) ? : "<NULL>") : "<NULL>");
	}
}

static inline void
kobj_log_add_err(const struct kobject *kobj,
		 const char *__safec_null_terminated __safec_nullable err_name,
		 const struct kobject *_Unchecked __safec_nullable parent,
		 int error)
{
	__unsafe {
		if (error == -EEXIST)
			pr_err("kobject_add_internal failed for %s with -EEXIST, don't try to register things with the same name in the same directory.\n",
			       err_name ? : "<NULL>");
		else
			pr_err("kobject_add_internal failed for %s (error: %d parent: %s)\n",
			       err_name ? : "<NULL>", error,
			       parent ? (kobject_name(parent) ? : "'none'") : "'none'");
	}
}

static inline struct kernfs_node *__safec_nullable
kobj_get_sd(struct kobject *kobj)
{
	__unsafe { return kobj->sd; }
}

static inline const char *_Unchecked __safec_nullable __null_terminated
kobj_get_name_unchecked(const struct kobject *kobj)
{
	__unsafe { return kobj->name; }
}

static inline void
kobj_free_const_unchecked(const char *_Unchecked __safec_nullable __null_terminated __safec_noescape s)
{
	__unsafe {
		if (s)
			kfree_const(__unsafe_null_terminated_to_indexable(s));
	}
}

static inline struct kset *_Unchecked __safec_nullable
kobj_get_kset_unchecked(struct kobject *kobj)
{
	__unsafe { return kobj->kset; }
}

static inline struct kernfs_node *_Unchecked __safec_nullable
kobj_get_sd_unchecked(struct kobject *kobj)
{
	__unsafe { return kobj->sd; }
}

static inline void
kobj_sysfs_put_unchecked(struct kernfs_node *_Unchecked __safec_nullable sd)
{
	__unsafe { sysfs_put(sd); }
}

__unsafe static inline void
kobj_free_kobj(struct kobject *kobj)
{
	kfree(kobj);
}

__unsafe static inline bool
kobj_type_has_release(const struct kobject *kobj)
{
	const struct kobj_type *__safec_nullable t = get_ktype(kobj);

	return t && !t->release;
}

__unsafe static inline void
kobj_type_release(struct kobject *kobj)
{
	const struct kobj_type *__safec_nullable t = get_ktype(kobj);

	if (t && t->release) {
		pr_debug("'%s' (%p): calling ktype release\n",
			 kobject_name(kobj) ? : "<NULL>", kobj);
		t->release(kobj);
	}
}

__unsafe static inline const struct kobj_ns_type_operations *__safec_nullable
kobj_type_child_ns_type(const struct kobject *parent,
			const struct kobj_type *ktype)
{
	return ktype->child_ns_type ? ktype->child_ns_type(parent) : NULL;
}

__unsafe static inline const char *__null_terminated
kobj_forge_nt_bidi(const char *__bidi_indexable p)
{
	return __unsafe_forge_null_terminated(const char *, p);
}

__unsafe static inline int
kobj_set_replaced_name(struct kobject *kobj,
		       const char *__null_terminated __safec_noescape s)
{
	const char *__safec_null_terminated __safec_nullable old_name = kobj->name;
	char *t = kstrdup(s, GFP_KERNEL);

	kfree_const(__null_terminated_to_indexable(s));
	if (!t)
		return -ENOMEM;
	if (old_name)
		kfree_const(__unsafe_null_terminated_to_indexable(old_name));
	kobj->name = __unsafe_forge_null_terminated(const char *,
						    strreplace(t, '/', '!'));
	return 0;
}

__unsafe static inline void
kobj_err_msg(const struct kobject *kobj, const char *__null_terminated err_str)
{
	pr_err("kobject (%p): %s\n", kobj, err_str);
}

static inline struct kobject *_Unchecked __safec_nullable
kobj_get_parent_unchecked(struct kobject *kobj)
{
	__unsafe { return kobj->parent; }
}

static inline void
kobj_put_unchecked(struct kobject *_Unchecked __safec_nullable kobj)
{
	__unsafe { kobject_put(kobj); }
}

__unsafe static inline int
kobj_sysfs_rename_dir_ns(struct kobject *kobj, const char *new_name)
{
	return sysfs_rename_dir_ns(kobj, new_name, kobject_namespace(kobj));
}

static inline const struct kobj_type *__safec_nullable
kobj_get_type(const struct kobject *kobj)
{
	__unsafe { return kobj->ktype; }
}

__unsafe static inline void
kobj_sysfs_remove_groups(struct kobject *kobj)
{
	const struct kobj_type *__safec_nullable ktype = get_ktype(kobj);

	if (ktype)
		sysfs_remove_groups(kobj, ktype->default_groups);
}

__unsafe static inline int
kobj_sysfs_move_dir_ns(struct kobject *kobj,
		       struct kobject *_Unchecked __safec_nullable new_parent)
{
	return sysfs_move_dir_ns(kobj, new_parent, kobject_namespace(kobj));
}

static inline struct kobject *_Unchecked __safec_nullable
kobj_get_move_parent(struct kobject *kobj,
		     struct kobject *__safec_nullable new_parent)
{
	struct kobject *__safec_nullable p = kobject_get(new_parent);

	if (!p) {
		struct kset *__safec_nullable kset;

		__unsafe { kset = kobj->kset; }
		if (kset)
			p = kobject_get(&kset->kobj);
	}
	return p;
}

__unsafe static inline struct ns_common *__safec_nullable
kobj_ns_ops_grab(const struct kobj_ns_type_operations *ops)
{
	return ops->grab_current_ns();
}

__unsafe static inline struct kobj_attribute *
to_kobj_attr(struct attribute *attr)
{
	return container_of_const(attr, struct kobj_attribute, attr);
}

__unsafe static inline struct kobject *__safec_nullable
kobj_find_in_kset(struct kset *kset, const char *name)
{
	struct kobject *k;

	list_for_each_entry(k, &kset->list, entry) {
		const char *__safec_null_terminated __safec_nullable kname = kobject_name(k);

		if (kname && !strcmp(kname, name))
			return kobject_get_unless_zero(k);
	}
	return NULL;
}

static inline void
kobj_free_nt(const char *__safec_nullable __null_terminated p)
{
	__unsafe {
		if (p)
			kfree(__null_terminated_to_indexable(p));
	}
}

__unsafe static inline const char *__null_terminated __safec_nullable
kobj_get_path_nt(const struct kobject *kobj, gfp_t gfp_mask)
{
	char *__safec_nullable path = kobject_get_path(kobj, gfp_mask);

	return path ? __unsafe_forge_null_terminated(const char *, path) : NULL;
}

__unsafe static inline char *_Owned __safec_nullable __null_terminated
kobj_alloc_move_env(const char *__null_terminated __safec_noescape devpath)
{
	size_t devpath_len = strlen(devpath);
	char *_Owned __safec_nullable devpath_string;

	devpath_string = kmalloc(devpath_len + 15, GFP_KERNEL);
	if (!devpath_string)
		return NULL;
	memcpy(devpath_string, "DEVPATH_OLD=", 12);
	memcpy(devpath_string + 12, __null_terminated_to_indexable(devpath),
	       devpath_len);
	devpath_string[12 + devpath_len] = '\0';
	return __unsafe_forge_null_terminated(char *_Owned, devpath_string);
}

__unsafe static inline void
kobj_fire_move_uevent(struct kobject *kobj,
		      char *_Owned __null_terminated devpath_string)
{
	char *__safec_nullable envp[2];

	envp[0] = __null_terminated_to_indexable(devpath_string);
	envp[1] = NULL;
	kobject_uevent_env(kobj, KOBJ_MOVE,
			   (char *_Unchecked __safec_nullable *_Unchecked __safec_nullable)envp);
	kfree(__null_terminated_to_indexable(devpath_string));
}

__unsafe static inline void kobj_err_already_init(const struct kobject *kobj)
{
	pr_err("kobject (%p): tried to init an initialized object, something is seriously wrong.\n",
	       kobj);
}

__unsafe static inline void kobj_err_uninit_add(const struct kobject *kobj)
{
	pr_err("kobject '%s' (%p): tried to add an uninitialized object, something is seriously wrong.\n",
	       kobject_name(kobj) ? : "<NULL>", kobj);
}

__unsafe static inline struct kobject *to_kobject_from_kref(struct kref *kref)
{
	return container_of(kref, struct kobject, kref);
}

/**
 * kobject_namespace() - Return @kobj's namespace tag.
 * @kobj: kobject in question
 *
 * Returns namespace tag of @kobj if its parent has namespace ops enabled
 * and thus @kobj should have a namespace tag associated with it.  Returns
 * %NULL otherwise.
 */
const struct ns_common *__safec_nullable kobject_namespace(const struct kobject *kobj)
{
	const struct kobj_ns_type_operations *__safec_nullable ns_ops = kobj_ns_ops(kobj);
	const struct kobj_type *__safec_nullable ktype = get_ktype(kobj);

	if (!ns_ops || ns_ops->type == KOBJ_NS_TYPE_NONE)
		return NULL;
	if (!ktype)
		return NULL;

	return kobj_type_namespace(kobj, ktype);
}

/**
 * kobject_get_ownership() - Get sysfs ownership data for @kobj.
 * @kobj: kobject in question
 * @uid: kernel user ID for sysfs objects
 * @gid: kernel group ID for sysfs objects
 *
 * Returns initial uid/gid pair that should be used when creating sysfs
 * representation of given kobject. Normally used to adjust ownership of
 * objects in a container.
 */
void kobject_get_ownership(const struct kobject *kobj, kuid_t *uid, kgid_t *gid)
{
	const struct kobj_type *__safec_nullable ktype = get_ktype(kobj);

	*uid = GLOBAL_ROOT_UID;
	*gid = GLOBAL_ROOT_GID;

	if (ktype)
		kobj_type_get_ownership(ktype, kobj, uid, gid);
}

static bool kobj_ns_type_is_valid(enum kobj_ns_type type)
{
	if ((type <= KOBJ_NS_TYPE_NONE) || (type >= KOBJ_NS_TYPES))
		return false;

	return true;
}

__unsafe static inline void
kobj_check_ns_ops(const struct kobj_ns_type_operations *ops)
{
	BUG_ON(!kobj_ns_type_is_valid(ops->type));
	BUG_ON(!kobj_ns_type_registered(ops->type));
}

static int create_dir(struct kobject *kobj)
{
	const struct kobj_ns_type_operations *__safec_nullable ops;
	struct kernfs_node *__safec_nullable sd;
	int error;

	error = kobj_sysfs_create_dir_ns(kobj);
	if (error)
		return error;

	error = kobj_sysfs_create_groups(kobj);
	if (error) {
		sysfs_remove_dir(kobj);
		return error;
	}

	/*
	 * @kobj->sd may be deleted by an ancestor going away.  Hold an
	 * extra reference so that it stays until @kobj is gone.
	 */
	sd = kobj_get_sd(kobj);
	if (sd)
		sysfs_get(sd);

	/*
	 * If @kobj has ns_ops, its children need to be filtered based on
	 * their namespace tags.  Enable namespace support on @kobj->sd.
	 */
	ops = kobj_child_ns_ops(kobj);
	if (ops) {
		kobj_check_ns_ops(ops);

		if (sd)
			sysfs_enable_ns(sd);
	}

	return 0;
}

static int get_kobj_path_length(const struct kobject *kobj)
{
	int length = 1;
	const struct kobject *__safec_nullable parent;

	/* walk up the ancestors until we hit the one pointing to the
	 * root.
	 * Add 1 to strlen for leading '/' of each level.
	 */
	for (parent = kobj; parent; parent = kobj_get_parent_const(parent)) {
		const char *__safec_null_terminated __safec_nullable name = kobj_get_name(parent);

		if (!name)
			return 0;
		length += strlen(name) + 1;
	}
	return length;
}

static int fill_kobj_path(const struct kobject *kobj,
			  char *__safec_counted_by(length) path, int length)
{
	const struct kobject *__safec_nullable parent;
	char *__bidi_indexable p = path;
	int pos = length;

	--pos;
	for (parent = kobj; parent; parent = kobj_get_parent_const(parent)) {
		const char *__safec_null_terminated __safec_nullable name = kobj_get_name(parent);
		int cur;

		if (!name)
			return -EINVAL;
		cur = strlen(name);
		/* back up enough to print this name with '/' */
		pos -= cur;
		if (pos <= 0)
			return -EINVAL;
		memcpy(p + pos, __null_terminated_to_indexable(name), cur);
		*(p + --pos) = '/';
	}

#ifdef __SAFE_C__
	{
		const char *__null_terminated dbg_path = kobj_forge_nt_bidi(p);

		pr_debug("'%s' (%p): %s: path = '%s'\n", kobject_name(kobj) ? : "<NULL>",
			 kobj, (const char *__null_terminated)__func__, dbg_path);
	}
#else
	pr_debug("'%s' (%p): %s: path = '%s'\n", kobject_name(kobj) ? : "<NULL>",
		 kobj, __func__, p);
#endif

	return 0;
}

/**
 * kobject_get_path() - Allocate memory and fill in the path for @kobj.
 * @kobj:	kobject in question, with which to build the path
 * @gfp_mask:	the allocation type used to allocate the path
 *
 * Return: The newly allocated memory, caller must free with kfree().
 */
__unsafe char *kobject_get_path(const struct kobject *kobj, gfp_t gfp_mask)
{
	char *path;
	int len;

retry:
	len = get_kobj_path_length(kobj);
	if (len == 0)
		return NULL;
	path = kzalloc(len, gfp_mask);
	if (!path)
		return NULL;
	if (fill_kobj_path(kobj, path, len)) {
		kfree(path);
		goto retry;
	}

	return __unsafe_forge_single(char *, path);
}
EXPORT_SYMBOL_GPL(kobject_get_path);

/* add the kobject to its kset's list */
static void kobj_kset_join(struct kobject *kobj)
{
	struct kset *__safec_nullable kset;

	__unsafe { kset = kobj->kset; }
	if (!kset)
		return;

	kset_get(kset);
	spin_lock(&kset->list_lock);
	list_add_tail(&kobj->entry, &kset->list);
	spin_unlock(&kset->list_lock);
}

/* remove the kobject from its kset's list */
static void kobj_kset_leave(struct kobject *kobj)
{
	struct kset *__safec_nullable kset;

	__unsafe { kset = kobj->kset; }
	if (!kset)
		return;

	spin_lock(&kset->list_lock);
	list_del_init(&kobj->entry);
	spin_unlock(&kset->list_lock);
	kset_put(kset);
}

static void kobject_init_internal(struct kobject *kobj)
{
	if (!kobj)
		return;
	kref_init(&kobj->kref);
	INIT_LIST_HEAD(&kobj->entry);
	kobj->state_in_sysfs = 0;
	kobj->state_add_uevent_sent = 0;
	kobj->state_remove_uevent_sent = 0;
	kobj->state_initialized = 1;
}


static int kobject_add_internal(struct kobject *kobj)
{
	int error = 0;
	struct kobject *_Unchecked __safec_nullable parent;
	struct kset *_Unchecked __safec_nullable kset;
	const char *__safec_null_terminated __safec_nullable name;

	if (!kobj)
		return -ENOENT;

	name = kobj_get_name(kobj);
	if (!name || !name[0]) {
		WARN(1,
		     "kobject: (%p): attempted to be registered with empty name!\n",
		     kobj);
		return -EINVAL;
	}

	kset = kobj_get_kset_unchecked(kobj);
	parent = kobj_get_unchecked(kobj_get_parent_unchecked(kobj));

	/* join kset if set, use it as parent if we do not already have one */
	if (kset) {
		if (!parent)
			parent = kobj_kset_get_unchecked(kset);
		kobj_kset_join(kobj);
		kobj->parent = parent;
	}

	kobj_log_add_internal(kobj, parent, kset);

	error = create_dir(kobj);
	if (error) {
		const char *__safec_null_terminated __safec_nullable err_name;

		kobj_kset_leave(kobj);
		kobj_put_unchecked(parent);
		kobj->parent = NULL;

		err_name = kobj_get_name(kobj);
		kobj_log_add_err(kobj, err_name, parent, error);
	} else
		kobj->state_in_sysfs = 1;

	return error;
}

/**
 * kobject_set_name_vargs() - Set the name of a kobject.
 * @kobj: struct kobject to set the name of
 * @fmt: format string used to build the name
 * @vargs: vargs to format the string.
 */
int kobject_set_name_vargs(struct kobject *kobj,
			   const char *__safec_nullable fmt, va_list vargs)
{
	const char *__null_terminated s;
	const char *__safec_null_terminated __safec_nullable old_name = kobj_get_name(kobj);

	if (old_name && !fmt)
		return 0;
	if (!fmt)
		return -EINVAL;

	s = kvasprintf_const(GFP_KERNEL, fmt, vargs);
	if (!s)
		return -ENOMEM;

	/*
	 * ewww... some of these buggers have '/' in the name ... If
	 * that's the case, we need to make sure we have an actual
	 * allocated copy to modify, since kvasprintf_const may have
	 * returned something from .rodata.
	 */
	if (strchr(s, '/'))
		return kobj_set_replaced_name(kobj, s);
#ifdef __SAFE_C__
	if (old_name)
		kfree_const(__unsafe_null_terminated_to_indexable(old_name));
#else
	kfree_const(old_name);
#endif
	kobj->name = s;

	return 0;
}

/**
 * kobject_set_name() - Set the name of a kobject.
 * @kobj: struct kobject to set the name of
 * @fmt: format string used to build the name
 *
 * This sets the name of the kobject.  If you have already added the
 * kobject to the system, you must call kobject_rename() in order to
 * change the name of the kobject.
 */
__unsafe int kobject_set_name(struct kobject *kobj, const char *fmt, ...)
{
	va_list vargs;
	int retval;

	va_start(vargs, fmt);
	retval = kobject_set_name_vargs(kobj, fmt, vargs);
	va_end(vargs);

	return retval;
}
EXPORT_SYMBOL(kobject_set_name);

/**
 * kobject_init() - Initialize a kobject structure.
 * @kobj: pointer to the kobject to initialize
 * @ktype: pointer to the ktype for this kobject.
 *
 * This function will properly initialize a kobject such that it can then
 * be passed to the kobject_add() call.
 *
 * After this function is called, the kobject MUST be cleaned up by a call
 * to kobject_put(), not by a call to kfree directly to ensure that all of
 * the memory is cleaned up properly.
 */
void kobject_init(struct kobject *kobj, const struct kobj_type *ktype)
{
	const char *__null_terminated err_str;

	if (!kobj) {
		err_str = "invalid kobject pointer!";
		goto error;
	}
	if (!ktype) {
		err_str = "must have a ktype to be initialized properly!\n";
		goto error;
	}
	if (kobj->state_initialized) {
		/* do not error out as sometimes we can recover */
		kobj_err_already_init(kobj);
		dump_stack_lvl(KERN_ERR);
	}

	kobject_init_internal(kobj);
	kobj->ktype = ktype;
	return;

error:
	kobj_err_msg(kobj, err_str);
	dump_stack_lvl(KERN_ERR);
}
EXPORT_SYMBOL(kobject_init);

static __printf(3, 0) int kobject_add_varg(struct kobject *kobj,
					   struct kobject *__safec_nullable parent,
					   const char *__safec_nullable fmt,
					   va_list vargs)
{
	int retval;

	retval = kobject_set_name_vargs(kobj, fmt, vargs);
	if (retval) {
		pr_err("can not set name properly!\n");
		return retval;
	}
	kobj->parent = parent;
	return kobject_add_internal(kobj);
}

__unsafe static __printf(3, 4) int __kobject_add_fmt(struct kobject *kobj,
					    struct kobject *__safec_nullable parent,
					    const char *__safec_nullable fmt, ...)
{
	va_list args;
	int retval;

	va_start(args, fmt);
	retval = kobject_add_varg(kobj, parent, fmt, args);
	va_end(args);

	return retval;
}

/**
 * kobject_add() - The main kobject add function.
 * @kobj: the kobject to add
 * @parent: pointer to the parent of the kobject.
 * @fmt: format to name the kobject with.
 *
 * The kobject name is set and added to the kobject hierarchy in this
 * function.
 *
 * If @parent is set, then the parent of the @kobj will be set to it.
 * If @parent is NULL, then the parent of the @kobj will be set to the
 * kobject associated with the kset assigned to this kobject.  If no kset
 * is assigned to the kobject, then the kobject will be located in the
 * root of the sysfs tree.
 *
 * Note, no "add" uevent will be created with this call, the caller should set
 * up all of the necessary sysfs files for the object and then call
 * kobject_uevent() with the UEVENT_ADD parameter to ensure that
 * userspace is properly notified of this kobject's creation.
 *
 * Return: If this function returns an error, kobject_put() must be
 *         called to properly clean up the memory associated with the
 *         object.  Under no instance should the kobject that is passed
 *         to this function be directly freed with a call to kfree(),
 *         that can leak memory.
 *
 *         If this function returns success, kobject_put() must also be called
 *         in order to properly clean up the memory associated with the object.
 *
 *         In short, once this function is called, kobject_put() MUST be called
 *         when the use of the object is finished in order to properly free
 *         everything.
 */
__unsafe int kobject_add(struct kobject *kobj, struct kobject *__safec_nullable parent,
		const char *__safec_nullable fmt, ...)
{
	va_list args;
	int retval;

	if (!kobj)
		return -EINVAL;

	if (!kobj->state_initialized) {
		kobj_err_uninit_add(kobj);
		dump_stack_lvl(KERN_ERR);
		return -EINVAL;
	}
	va_start(args, fmt);
	retval = kobject_add_varg(kobj, parent, fmt, args);
	va_end(args);

	return retval;
}
EXPORT_SYMBOL(kobject_add);

/**
 * kobject_init_and_add() - Initialize a kobject structure and add it to
 *                          the kobject hierarchy.
 * @kobj: pointer to the kobject to initialize
 * @ktype: pointer to the ktype for this kobject.
 * @parent: pointer to the parent of this kobject.
 * @fmt: the name of the kobject.
 *
 * This function combines the call to kobject_init() and kobject_add().
 *
 * If this function returns an error, kobject_put() must be called to
 * properly clean up the memory associated with the object.  This is the
 * same type of error handling after a call to kobject_add() and kobject
 * lifetime rules are the same here.
 */
__unsafe int kobject_init_and_add(struct kobject *kobj, const struct kobj_type *ktype,
			 struct kobject *__safec_nullable parent,
			 const char *__safec_nullable fmt, ...)
{
	va_list args;
	int retval;

	kobject_init(kobj, ktype);

	va_start(args, fmt);
	retval = kobject_add_varg(kobj, parent, fmt, args);
	va_end(args);

	return retval;
}
EXPORT_SYMBOL_GPL(kobject_init_and_add);

/**
 * kobject_rename() - Change the name of an object.
 * @kobj: object in question.
 * @new_name: object's new name
 *
 * It is the responsibility of the caller to provide mutual
 * exclusion between two different calls of kobject_rename
 * on the same kobject and to ensure that new_name is valid and
 * won't conflict with other kobjects.
 */
int kobject_rename(struct kobject *kobj, const char *new_name)
{
	int error = 0;
#ifdef __SAFE_C__
	const char *__safec_nullable __null_terminated devpath = NULL;
	const char *_Unchecked __safec_nullable __null_terminated dup_name = NULL;
	const char *__null_terminated name;
	char *_Owned __safec_nullable __null_terminated devpath_string = NULL;
#else
	const char *devpath = NULL;
	const char *dup_name = NULL, *name;
	char *devpath_string = NULL;
	char *envp[2];
#endif

	kobj = kobject_get(kobj);
	if (!kobj)
		return -EINVAL;
	if (!kobj->parent) {
		kobject_put(kobj);
		return -EINVAL;
	}

#ifdef __SAFE_C__
	devpath = kobj_get_path_nt(kobj, GFP_KERNEL);
#else
	devpath = kobject_get_path(kobj, GFP_KERNEL);
#endif
	if (!devpath) {
		error = -ENOMEM;
		goto out;
	}
#ifdef __SAFE_C__
	devpath_string = kobj_alloc_move_env(devpath);
	kobj_free_nt(devpath);
	devpath = NULL;
	if (!devpath_string) {
		error = -ENOMEM;
		goto out;
	}
#else
	devpath_string = kmalloc(strlen(devpath) + 15, GFP_KERNEL);
	if (!devpath_string) {
		error = -ENOMEM;
		goto out;
	}
	sprintf(devpath_string, "DEVPATH_OLD=%s", devpath);
	envp[0] = devpath_string;
	envp[1] = NULL;
#endif

	name = kstrdup_const(new_name, GFP_KERNEL);
	if (!name) {
		error = -ENOMEM;
		goto out;
	}
	dup_name = name;

	error = kobj_sysfs_rename_dir_ns(kobj, new_name);
	if (error)
		goto out;

	/* Install the new kobject name */
	dup_name = kobj_get_name_unchecked(kobj);
	kobj->name = name;

	/* This function is mostly/only used for network interface.
	 * Some hotplug package track interfaces by their name and
	 * therefore want to know when the name is changed by the user. */
#ifdef __SAFE_C__
	kobj_fire_move_uevent(kobj, devpath_string);
	devpath_string = NULL;
#else
	kobject_uevent_env(kobj, KOBJ_MOVE, envp);
#endif

out:
#ifdef __SAFE_C__
	kobj_free_const_unchecked(dup_name);
	kobj_free_owned_str(devpath_string);
#else
	kfree_const(dup_name);
	kfree(devpath_string);
	kfree(devpath);
#endif
	kobject_put(kobj);

	return error;
}
EXPORT_SYMBOL_GPL(kobject_rename);

/**
 * kobject_move() - Move object to another parent.
 * @kobj: object in question.
 * @new_parent: object's new parent (can be NULL)
 */
int kobject_move(struct kobject *kobj, struct kobject *__safec_nullable new_parent)
{
	int error;
	struct kobject *_Unchecked __safec_nullable old_parent;
	struct kobject *_Unchecked __safec_nullable move_parent = NULL;
#ifdef __SAFE_C__
	const char *__safec_nullable __null_terminated devpath = NULL;
	char *_Owned __safec_nullable __null_terminated devpath_string = NULL;
#else
	const char *devpath = NULL;
	char *devpath_string = NULL;
	char *envp[2];
#endif

	kobj = kobject_get(kobj);
	if (!kobj)
		return -EINVAL;
	move_parent = kobj_get_move_parent(kobj, new_parent);

	/* old object path */
#ifdef __SAFE_C__
	devpath = kobj_get_path_nt(kobj, GFP_KERNEL);
#else
	devpath = kobject_get_path(kobj, GFP_KERNEL);
#endif
	if (!devpath) {
		error = -ENOMEM;
		goto out;
	}
#ifdef __SAFE_C__
	devpath_string = kobj_alloc_move_env(devpath);
	kobj_free_nt(devpath);
	devpath = NULL;
	if (!devpath_string) {
		error = -ENOMEM;
		goto out;
	}
#else
	devpath_string = kmalloc(strlen(devpath) + 15, GFP_KERNEL);
	if (!devpath_string) {
		error = -ENOMEM;
		goto out;
	}
	sprintf(devpath_string, "DEVPATH_OLD=%s", devpath);
	envp[0] = devpath_string;
	envp[1] = NULL;
#endif
	error = kobj_sysfs_move_dir_ns(kobj, move_parent);
	if (error)
		goto out;
	old_parent = kobj_get_parent_unchecked(kobj);
	kobj->parent = move_parent;
	move_parent = NULL;
	kobj_put_unchecked(old_parent);
#ifdef __SAFE_C__
	kobj_fire_move_uevent(kobj, devpath_string);
	devpath_string = NULL;
#else
	kobject_uevent_env(kobj, KOBJ_MOVE, envp);
#endif
out:
	kobj_put_unchecked(move_parent);
	kobject_put(kobj);
#ifdef __SAFE_C__
	kobj_free_owned_str(devpath_string);
#else
	kfree(devpath_string);
	kfree(devpath);
#endif
	return error;
}
EXPORT_SYMBOL_GPL(kobject_move);

static void __kobject_del(struct kobject *kobj)
{
	struct kernfs_node *_Unchecked __safec_nullable sd;

	sd = kobj_get_sd_unchecked(kobj);

	kobj_sysfs_remove_groups(kobj);

	/* send "remove" if the caller did not do it but sent "add" */
	if (kobj->state_add_uevent_sent && !kobj->state_remove_uevent_sent) {
		pr_debug("'%s' (%p): auto cleanup 'remove' event\n",
			 kobject_name(kobj) ? : "<NULL>", kobj);
		kobject_uevent(kobj, KOBJ_REMOVE);
	}

	sysfs_remove_dir(kobj);
	kobj_sysfs_put_unchecked(sd);

	kobj->state_in_sysfs = 0;
	kobj_kset_leave(kobj);
	kobj->parent = NULL;
}

/**
 * kobject_del() - Unlink kobject from hierarchy.
 * @kobj: object.
 *
 * This is the function that should be called to delete an object
 * successfully added via kobject_add().
 */
void kobject_del(struct kobject *__safec_nullable kobj)
{
	struct kobject *_Unchecked __safec_nullable parent;

	if (!kobj)
		return;

	parent = kobj_get_parent_unchecked(kobj);
	__kobject_del(kobj);
	kobj_put_unchecked(parent);
}
EXPORT_SYMBOL(kobject_del);

/**
 * kobject_get() - Increment refcount for object.
 * @kobj: object.
 */
struct kobject *__safec_nullable kobject_get(struct kobject *__safec_nullable kobj)
{
	if (kobj) {
		if (!kobj->state_initialized)
			WARN(1, KERN_WARNING
				"kobject: '%s' (%p): is not initialized, yet kobject_get() is being called.\n",
			     kobject_name(kobj) ? : "<NULL>", kobj);
		kref_get(&kobj->kref);
	}
	return kobj;
}
EXPORT_SYMBOL(kobject_get);

struct kobject *__safec_nullable __must_check kobject_get_unless_zero(struct kobject *__safec_nullable kobj)
{
	if (!kobj)
		return NULL;
	if (!kref_get_unless_zero(&kobj->kref))
		kobj = NULL;
	return kobj;
}
EXPORT_SYMBOL(kobject_get_unless_zero);

/*
 * kobject_cleanup - free kobject resources.
 * @kobj: object to cleanup
 */
static void kobject_cleanup(struct kobject *kobj)
{
	struct kobject *_Unchecked __safec_nullable parent = kobj_get_parent_unchecked(kobj);
	const char *_Unchecked __safec_nullable __null_terminated name = kobj_get_name_unchecked(kobj);

	pr_debug("'%s' (%p): %s, parent %p\n",
		 name ? : "<NULL>", kobj, (const char *__null_terminated)__func__, parent);

	if (kobj_type_has_release(kobj))
		pr_debug("'%s' (%p): does not have a release() function, it is broken and must be fixed. See Documentation/core-api/kobject.rst.\n",
			 name ? : "<NULL>", kobj);

	/* remove from sysfs if the caller did not do it */
	if (kobj->state_in_sysfs) {
		pr_debug("'%s' (%p): auto cleanup kobject_del\n",
			 name ? : "<NULL>", kobj);
		__kobject_del(kobj);
	} else {
		/* avoid dropping the parent reference unnecessarily */
		parent = NULL;
	}

	kobj_type_release(kobj);

	/* free name if we allocated it */
	if (name) {
		pr_debug("'%s': free name\n", name);
#ifdef __SAFE_C__
		kobj_free_const_unchecked(name);
#else
		kfree_const(name);
#endif
	}

	kobj_put_unchecked(parent);
}

#ifdef CONFIG_DEBUG_KOBJECT_RELEASE
static void kobject_delayed_cleanup(struct work_struct *work)
{
	kobject_cleanup(container_of(to_delayed_work(work),
				     struct kobject, release));
}
#endif

static void kobject_release(struct kref *kref)
{
	struct kobject *kobj = to_kobject_from_kref(kref);
#ifdef CONFIG_DEBUG_KOBJECT_RELEASE
	unsigned long delay = HZ + HZ * get_random_u32_below(4);
	pr_info("'%s' (%p): %s, parent %p (delayed %ld)\n",
		kobject_name(kobj), kobj, __func__, kobj->parent, delay);
	INIT_DELAYED_WORK(&kobj->release, kobject_delayed_cleanup);

	schedule_delayed_work(&kobj->release, delay);
#else
	kobject_cleanup(kobj);
#endif
}

/**
 * kobject_put() - Decrement refcount for object.
 * @kobj: object.
 *
 * Decrement the refcount, and if 0, call kobject_cleanup().
 */
void kobject_put(struct kobject *__safec_nullable kobj)
{
	if (kobj) {
		if (!kobj->state_initialized)
			WARN(1, KERN_WARNING
				"kobject: '%s' (%p): is not initialized, yet kobject_put() is being called.\n",
			     kobject_name(kobj) ? : "<NULL>", kobj);
		kref_put(&kobj->kref, kobject_release);
	}
}
EXPORT_SYMBOL(kobject_put);

static void dynamic_kobj_release(struct kobject *kobj)
{
	pr_debug("(%p): %s\n", kobj, (const char *__null_terminated)__func__);
	kobj_free_kobj(kobj);
}

static const struct kobj_type dynamic_kobj_ktype = {
	.release	= dynamic_kobj_release,
	.sysfs_ops	= &kobj_sysfs_ops,
};

/**
 * kobject_create() - Create a struct kobject dynamically.
 *
 * This function creates a kobject structure dynamically and sets it up
 * to be a "dynamic" kobject with a default release function set up.
 *
 * If the kobject was not able to be created, NULL will be returned.
 * The kobject structure returned from here must be cleaned up with a
 * call to kobject_put() and not kfree(), as kobject_init() has
 * already been called on this structure.
 */
__unsafe static struct kobject *__safec_nullable kobject_create(void)
{
	struct kobject *kobj;

	kobj = kzalloc(sizeof(*kobj), GFP_KERNEL);
	if (!kobj)
		return NULL;

	kobject_init(kobj, &dynamic_kobj_ktype);
	return kobj;
}

/**
 * kobject_create_and_add() - Create a struct kobject dynamically and
 *                            register it with sysfs.
 * @name: the name for the kobject
 * @parent: the parent kobject of this kobject, if any.
 *
 * This function creates a kobject structure dynamically and registers it
 * with sysfs.  When you are finished with this structure, call
 * kobject_put() and the structure will be dynamically freed when
 * it is no longer being used.
 *
 * If the kobject was not able to be created, NULL will be returned.
 */
__unsafe struct kobject *__safec_nullable kobject_create_and_add(const char *name,
								struct kobject *__safec_nullable parent)
{
	struct kobject *kobj;
	int retval;

	kobj = kobject_create();
	if (!kobj)
		return NULL;

	retval = __kobject_add_fmt(kobj, parent, "%s", name);
	if (retval) {
		pr_warn("%s: kobject_add error: %d\n",
			(const char *__null_terminated)__func__, retval);
		kobject_put(kobj);
		return NULL;
	}
	return kobj;
}
EXPORT_SYMBOL_GPL(kobject_create_and_add);

/**
 * kset_init() - Initialize a kset for use.
 * @k: kset
 */
void kset_init(struct kset *k)
{
	kobject_init_internal(&k->kobj);
	INIT_LIST_HEAD(&k->list);
	spin_lock_init(&k->list_lock);
}

/* default kobject attribute operations */
static ssize_t kobj_attr_show(struct kobject *kobj, struct attribute *attr,
			      char *buf)
{
	struct kobj_attribute *kattr;
	ssize_t ret = -EIO;

	kattr = to_kobj_attr(attr);
	if (kattr->show)
		ret = kattr->show(kobj, kattr, buf);
	else if (kattr->show_const)
		ret = kattr->show_const(kobj, kattr, buf);
	return ret;
}

static ssize_t kobj_attr_store(struct kobject *kobj, struct attribute *attr,
			       const char *buf, size_t count)
{
	struct kobj_attribute *kattr;
	ssize_t ret = -EIO;

	kattr = to_kobj_attr(attr);
	if (kattr->store)
		ret = kattr->store(kobj, kattr, buf, count);
	else if (kattr->store_const)
		ret = kattr->store_const(kobj, kattr, buf, count);
	return ret;
}

const struct sysfs_ops kobj_sysfs_ops = {
	.show	= kobj_attr_show,
	.store	= kobj_attr_store,
};
EXPORT_SYMBOL_GPL(kobj_sysfs_ops);

/**
 * kset_register() - Initialize and add a kset.
 * @k: kset.
 *
 * NOTE: On error, the kset.kobj.name allocated by kobject_set_name()
 * is freed, it can not be used any more.
 */
int kset_register(struct kset *k)
{
	int err;

	if (!k)
		return -EINVAL;

	if (!k->kobj.ktype) {
		pr_err("must have a ktype to be initialized properly!\n");
		return -EINVAL;
	}

	kset_init(k);
	err = kobject_add_internal(&k->kobj);
	if (err) {
#ifdef __SAFE_C__
		const char *__safec_null_terminated __safec_nullable old_name = kobj_get_name(&k->kobj);

		if (old_name)
			kfree_const(__unsafe_null_terminated_to_indexable(old_name));
#else
		kfree_const(k->kobj.name);
#endif
		/* Set it to NULL to avoid accessing bad pointer in callers. */
		k->kobj.name = NULL;
		return err;
	}
	kobject_uevent(&k->kobj, KOBJ_ADD);
	return 0;
}
EXPORT_SYMBOL(kset_register);

/**
 * kset_unregister() - Remove a kset.
 * @k: kset.
 */
void kset_unregister(struct kset *k)
{
	if (!k)
		return;
	kobject_del(&k->kobj);
	kobject_put(&k->kobj);
}
EXPORT_SYMBOL(kset_unregister);

/**
 * kset_find_obj() - Search for object in kset.
 * @kset: kset we're looking in.
 * @name: object's name.
 *
 * Lock kset via @kset->subsys, and iterate over @kset->list,
 * looking for a matching kobject. If matching object is found
 * take a reference and return the object.
 */
struct kobject *__safec_nullable kset_find_obj(struct kset *kset, const char *name)
{
	struct kobject *__safec_nullable ret;

	spin_lock(&kset->list_lock);
	ret = kobj_find_in_kset(kset, name);
	spin_unlock(&kset->list_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(kset_find_obj);

__unsafe static void kset_release(struct kobject *kobj)
{
	struct kset *kset = container_of(kobj, struct kset, kobj);

	pr_debug("'%s' (%p): %s\n",
		 kobject_name(kobj) ? : "<NULL>", kobj,
		 (const char *__null_terminated)__func__);
	kfree(kset);
}

static void kset_get_ownership(const struct kobject *kobj, kuid_t *uid, kgid_t *gid)
{
	const struct kobject *__safec_nullable parent = kobj_get_parent_const(kobj);

	if (parent)
		kobject_get_ownership(parent, uid, gid);
}

static const struct kobj_type kset_ktype = {
	.sysfs_ops	= &kobj_sysfs_ops,
	.release	= kset_release,
	.get_ownership	= kset_get_ownership,
};

/**
 * kset_create() - Create a struct kset dynamically.
 *
 * @name: the name for the kset
 * @uevent_ops: a struct kset_uevent_ops for the kset
 * @parent_kobj: the parent kobject of this kset, if any.
 *
 * This function creates a kset structure dynamically.  This structure can
 * then be registered with the system and show up in sysfs with a call to
 * kset_register().  When you are finished with this structure, if
 * kset_register() has been called, call kset_unregister() and the
 * structure will be dynamically freed when it is no longer being used.
 *
 * If the kset was not able to be created, NULL will be returned.
 */
__unsafe static struct kset *__safec_nullable kset_create(const char *name,
						 const struct kset_uevent_ops *__safec_nullable uevent_ops,
						 struct kobject *__safec_nullable parent_kobj)
{
	struct kset *kset;
	int retval;

	kset = kzalloc(sizeof(*kset), GFP_KERNEL);
	if (!kset)
		return NULL;
	retval = kobject_set_name(&kset->kobj, "%s", name);
	if (retval) {
		kfree(kset);
		return NULL;
	}
	kset->uevent_ops = uevent_ops;
	kset->kobj.parent = parent_kobj;

	/*
	 * The kobject of this kset will have a type of kset_ktype and belong to
	 * no kset itself.  That way we can properly free it when it is
	 * finished being used.
	 */
	kset->kobj.ktype = &kset_ktype;
	kset->kobj.kset = NULL;

	return kset;
}

/**
 * kset_create_and_add() - Create a struct kset dynamically and add it to sysfs.
 *
 * @name: the name for the kset
 * @uevent_ops: a struct kset_uevent_ops for the kset
 * @parent_kobj: the parent kobject of this kset, if any.
 *
 * This function creates a kset structure dynamically and registers it
 * with sysfs.  When you are finished with this structure, call
 * kset_unregister() and the structure will be dynamically freed when it
 * is no longer being used.
 *
 * If the kset was not able to be created, NULL will be returned.
 */
__unsafe struct kset *__safec_nullable kset_create_and_add(const char *name,
						 const struct kset_uevent_ops *__safec_nullable uevent_ops,
						 struct kobject *__safec_nullable parent_kobj)
{
	struct kset *kset;
	int error;

	kset = kset_create(name, uevent_ops, parent_kobj);
	if (!kset)
		return NULL;
	error = kset_register(kset);
	if (error) {
		kfree(kset);
		return NULL;
	}
	return kset;
}
EXPORT_SYMBOL_GPL(kset_create_and_add);


#ifndef CONFIG_PREEMPT_RT
__unsafe static spinlock_t kobj_ns_type_lock = __SPIN_LOCK_INITIALIZER(kobj_ns_type_lock);
#else
__unsafe static DEFINE_SPINLOCK(kobj_ns_type_lock);
#endif

struct kobj_ns_ops_table {
	const struct kobj_ns_type_operations *_Unchecked __safec_nullable ops[KOBJ_NS_TYPES];
};
__unsafe static struct kobj_ns_ops_table kobj_ns_ops_tbl;

static inline const struct kobj_ns_type_operations *__safec_nullable
kobj_ns_get_ops(const struct kobj_ns_ops_table *tbl, enum kobj_ns_type type)
{
	__unsafe { return tbl->ops[type]; }
}

static inline void
kobj_ns_set_ops(struct kobj_ns_ops_table *tbl, enum kobj_ns_type type,
		const struct kobj_ns_type_operations *ops)
{
	__unsafe { tbl->ops[type] = ops; }
}

int kobj_ns_type_register(const struct kobj_ns_type_operations *ops)
{
	enum kobj_ns_type type = ops->type;
	int error;

	spin_lock(&kobj_ns_type_lock);

	error = -EINVAL;
	if (!kobj_ns_type_is_valid(type))
		goto out;

	error = -EBUSY;
	if (kobj_ns_get_ops(&kobj_ns_ops_tbl, type))
		goto out;

	error = 0;
	kobj_ns_set_ops(&kobj_ns_ops_tbl, type, ops);

out:
	spin_unlock(&kobj_ns_type_lock);
	return error;
}

int kobj_ns_type_registered(enum kobj_ns_type type)
{
	int registered = 0;

	spin_lock(&kobj_ns_type_lock);
	if (kobj_ns_type_is_valid(type))
		registered = kobj_ns_get_ops(&kobj_ns_ops_tbl, type) != NULL;
	spin_unlock(&kobj_ns_type_lock);

	return registered;
}

const struct kobj_ns_type_operations *__safec_nullable kobj_child_ns_ops(const struct kobject *__safec_nullable parent)
{
	const struct kobj_ns_type_operations *__safec_nullable ops = NULL;

	if (parent) {
		const struct kobj_type *__safec_nullable ktype = kobj_get_type(parent);

		if (ktype)
			ops = kobj_type_child_ns_type(parent, ktype);
	}

	return ops;
}

const struct kobj_ns_type_operations *__safec_nullable kobj_ns_ops(const struct kobject *kobj)
{
	return kobj_child_ns_ops(kobj_get_parent_const(kobj));
}

bool kobj_ns_current_may_mount(enum kobj_ns_type type)
{
	bool may_mount = true;

	spin_lock(&kobj_ns_type_lock);
	if (kobj_ns_type_is_valid(type)) {
		const struct kobj_ns_type_operations *__safec_nullable ops =
			kobj_ns_get_ops(&kobj_ns_ops_tbl, type);

		if (ops)
			may_mount = ops->current_may_mount();
	}
	spin_unlock(&kobj_ns_type_lock);

	return may_mount;
}

struct ns_common *__safec_nullable kobj_ns_grab_current(enum kobj_ns_type type)
{
	struct ns_common *__safec_nullable ns = NULL;

	spin_lock(&kobj_ns_type_lock);
	if (kobj_ns_type_is_valid(type)) {
		const struct kobj_ns_type_operations *__safec_nullable ops =
			kobj_ns_get_ops(&kobj_ns_ops_tbl, type);

		if (ops)
			ns = kobj_ns_ops_grab(ops);
	}
	spin_unlock(&kobj_ns_type_lock);

	return ns;
}
EXPORT_SYMBOL_GPL(kobj_ns_grab_current);

void kobj_ns_drop(enum kobj_ns_type type, struct ns_common *ns)
{
	spin_lock(&kobj_ns_type_lock);
	if (kobj_ns_type_is_valid(type)) {
		const struct kobj_ns_type_operations *__safec_nullable ops =
			kobj_ns_get_ops(&kobj_ns_ops_tbl, type);

		if (ops && ops->drop_ns)
			ops->drop_ns(ns);
	}
	spin_unlock(&kobj_ns_type_lock);
}
EXPORT_SYMBOL_GPL(kobj_ns_drop);

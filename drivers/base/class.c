// SPDX-License-Identifier: GPL-2.0
/*
 * class.c - basic device class management
 *
 * Copyright (c) 2002-3 Patrick Mochel
 * Copyright (c) 2002-3 Open Source Development Labs
 * Copyright (c) 2003-2004 Greg Kroah-Hartman
 * Copyright (c) 2003-2004 IBM Corp.
 */

#include <linux/device/class.h>
#include <linux/device.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/string.h>
#include <linux/kdev_t.h>
#include <linux/err.h>
#include <linux/slab.h>
#include <linux/blkdev.h>
#include <linux/mutex.h>
#include "base.h"

/* /sys/class */
struct class_kset_box {
	struct kset *_Unchecked __safec_nullable ptr;
};
__unsafe static struct class_kset_box class_kset_box;
#define class_kset (class_kset_box.ptr)

__unsafe static __always_inline struct class_attribute *
to_class_attr(const struct attribute *attr)
{
	return container_of(attr, struct class_attribute, attr);
}

__unsafe static __always_inline struct subsys_private *
class_subsys_priv_from_kobj(struct kobject *kobj)
{
	return to_subsys_private(kobj);
}

__unsafe static __always_inline const struct subsys_private *
class_subsys_priv_from_kobj_const(const struct kobject *kobj)
{
	return to_subsys_private(kobj);
}

__unsafe static __always_inline void
class_subsys_put(const struct subsys_private *__safec_nullable sp)
{
	subsys_put((struct subsys_private *)sp);
}

__unsafe static __always_inline int
class_subsys_create_file_ns(const struct subsys_private *sp,
			    const struct attribute *attr,
			    const struct ns_common *__safec_nullable ns)
{
	return sysfs_create_file_ns(&((struct subsys_private *)sp)->subsys.kobj,
				    attr, ns);
}

__unsafe static __always_inline void
class_subsys_remove_file_ns(const struct subsys_private *sp,
			    const struct attribute *attr,
			    const struct ns_common *__safec_nullable ns)
{
	sysfs_remove_file_ns(&((struct subsys_private *)sp)->subsys.kobj,
			     attr, ns);
}

__unsafe static __always_inline struct subsys_private *__safec_nullable
class_find_subsys_locked(struct kset *ks, const struct class *class)
{
	struct kobject *kobj;

	list_for_each_entry(kobj, &ks->list, entry) {
		struct kset *kset = container_of(kobj, struct kset, kobj);
		struct subsys_private *entry =
			container_of_const(kset, struct subsys_private, subsys);

		if (entry->class == class)
			return entry;
	}
	return NULL;
}

/**
 * class_to_subsys - Turn a struct class into a struct subsys_private
 *
 * @class: pointer to the struct bus_type to look up
 *
 * The driver core internals need to work on the subsys_private structure, not
 * the external struct class pointer.  This function walks the list of
 * registered classes in the system and finds the matching one and returns the
 * internal struct subsys_private that relates to that class.
 *
 * Note, the reference count of the return value is INCREMENTED if it is not
 * NULL.  A call to subsys_put() must be done when finished with the pointer in
 * order for it to be properly freed.
 */
struct subsys_private *__safec_nullable class_to_subsys(const struct class *__safec_nullable class)
{
	struct subsys_private *__safec_nullable sp = NULL;
	struct kset *__safec_nullable ks;

	__unsafe { ks = class_kset; }

	if (!class || !ks)
		return NULL;

	spin_lock(&ks->list_lock);

	if (list_empty(&ks->list))
		goto done;

	sp = class_find_subsys_locked(ks, class);
done:
	sp = subsys_get(sp);
	spin_unlock(&ks->list_lock);
	return sp;
}

static ssize_t class_attr_show(struct kobject *kobj, struct attribute *attr,
			       char *buf)
{
	struct class_attribute *class_attr = to_class_attr(attr);
	struct subsys_private *cp = class_subsys_priv_from_kobj(kobj);
	ssize_t ret = -EIO;

	__unsafe {
		if (class_attr->show)
			ret = class_attr->show(cp->class, class_attr, buf);
	}
	return ret;
}

static ssize_t class_attr_store(struct kobject *kobj, struct attribute *attr,
				const char *buf, size_t count)
{
	struct class_attribute *class_attr = to_class_attr(attr);
	struct subsys_private *cp = class_subsys_priv_from_kobj(kobj);
	ssize_t ret = -EIO;

	__unsafe {
		if (class_attr->store)
			ret = class_attr->store(cp->class, class_attr, buf, count);
	}
	return ret;
}

__unsafe static void class_release(struct kobject *kobj)
{
	struct subsys_private *cp = class_subsys_priv_from_kobj(kobj);
	const struct class *class = cp->class;

	pr_debug("class '%s': release.\n", class->name);

	if (class->class_release)
		class->class_release(class);
	else
		pr_debug("class '%s' does not have a release() function, "
			 "be careful\n", class->name);

	lockdep_unregister_key(__safec_subsys_lock_key(cp));
	kfree(cp);
}

__unsafe static const struct kobj_ns_type_operations *__safec_nullable
class_child_ns_type(const struct kobject *kobj)
{
	const struct subsys_private *cp = class_subsys_priv_from_kobj_const(kobj);
	const struct class *class = cp->class;

	return class->ns_type;
}

static const struct sysfs_ops class_sysfs_ops = {
	.show	   = class_attr_show,
	.store	   = class_attr_store,
};

static const struct kobj_type class_ktype = {
	.sysfs_ops	= &class_sysfs_ops,
	.release	= class_release,
	.child_ns_type	= class_child_ns_type,
};

int class_create_file_ns(const struct class *cls, const struct class_attribute *attr,
			 const struct ns_common *__safec_nullable ns)
{
	struct subsys_private *__safec_nullable sp = class_to_subsys(cls);
	int error;

	if (!sp)
		return -EINVAL;

	error = class_subsys_create_file_ns(sp, &attr->attr, ns);
	class_subsys_put(sp);

	return error;
}
EXPORT_SYMBOL_GPL(class_create_file_ns);

void class_remove_file_ns(const struct class *cls, const struct class_attribute *attr,
			  const struct ns_common *__safec_nullable ns)
{
	struct subsys_private *__safec_nullable sp = class_to_subsys(cls);

	if (!sp)
		return;

	class_subsys_remove_file_ns(sp, &attr->attr, ns);
	class_subsys_put(sp);
}
EXPORT_SYMBOL_GPL(class_remove_file_ns);

static struct device *klist_class_to_dev(struct klist_node *n)
{
	struct device_private *p = to_device_private_class(n);
	struct device *dev;

	__unsafe { dev = p->device; }
	return dev;
}

static void klist_class_dev_get(struct klist_node *n)
{
	struct device *dev = klist_class_to_dev(n);

	get_device(dev);
}

static void klist_class_dev_put(struct klist_node *n)
{
	struct device *dev = klist_class_to_dev(n);

	put_device(dev);
}

__unsafe static __always_inline void
class_subsys_unregister(const struct subsys_private *sp, const struct class *cls)
{
	if (cls->class_groups)
		sysfs_remove_groups(&((struct subsys_private *)sp)->subsys.kobj,
				    cls->class_groups);
	kset_unregister(&((struct subsys_private *)sp)->subsys);
	subsys_put((struct subsys_private *)sp);
}

__unsafe static __always_inline int class_validate_ns(const struct class *cls)
{
	if (cls->ns_type && !cls->namespace) {
		pr_err("%s: class '%s' does not have namespace\n",
		       (const char *__null_terminated)__func__, cls->name);
		return -EINVAL;
	}
	if (!cls->ns_type && cls->namespace) {
		pr_err("%s: class '%s' does not have ns_type\n",
		       (const char *__null_terminated)__func__, cls->name);
		return -EINVAL;
	}
	return 0;
}

__unsafe static __always_inline void
class_klist_iter_init_node(const struct subsys_private *sp, struct klist_iter *ki,
			   const struct klist_node *__safec_nullable pos)
{
	klist_iter_init_node(&((struct subsys_private *)sp)->klist_devices, ki,
			     (struct klist_node *)pos);
}

__unsafe int class_register(const struct class *cls)
{
	struct subsys_private *cp;
	struct lock_class_key *__single key;
	int error;

	pr_debug("device class '%s': registering\n", cls->name);

	error = class_validate_ns(cls);
	if (error)
		return error;

	cp = kzalloc_obj(*cp);
	if (!cp)
		return -ENOMEM;
	klist_init(&cp->klist_devices, klist_class_dev_get, klist_class_dev_put);
	INIT_LIST_HEAD(&cp->interfaces);
	kset_init(&cp->glue_dirs);
	key = __safec_subsys_lock_key(cp);
	lockdep_register_key(key);
	__mutex_init(&cp->mutex, "subsys mutex", key);
	error = kobject_set_name(&cp->subsys.kobj, "%s", cls->name);
	if (error)
		goto err_out;

	if (class_kset)
		cp->subsys.kobj.kset = class_kset;
	cp->subsys.kobj.ktype = &class_ktype;
	cp->class = cls;

	error = kset_register(&cp->subsys);
	if (error)
		goto err_out;

	if (cls->class_groups) {
		error = sysfs_create_groups(&cp->subsys.kobj, cls->class_groups);
		if (error) {
			const char *__safec_null_terminated __safec_nullable kname =
				cp->subsys.kobj.name;

			kobject_del(&cp->subsys.kobj);
			if (kname)
				kfree_const(__null_terminated_to_indexable(kname));
			goto err_out;
		}
	}
	return 0;

err_out:
	lockdep_unregister_key(key);
	kfree(cp);
	return error;
}
EXPORT_SYMBOL_GPL(class_register);

void class_unregister(const struct class *cls)
{
	struct subsys_private *__safec_nullable sp = class_to_subsys(cls);

	if (!sp)
		return;

	pr_debug("device class '%s': unregistering\n", cls->name);

	class_subsys_unregister(sp, cls);
}
EXPORT_SYMBOL_GPL(class_unregister);

__unsafe static void class_create_release(const struct class *cls)
{
	pr_debug("%s called for %s\n", (const char *__null_terminated)__func__, cls->name);
	kfree(cls);
}

/**
 * class_create - create a struct class structure
 * @name: pointer to a string for the name of this class.
 *
 * This is used to create a struct class pointer that can then be used
 * in calls to device_create().
 *
 * Returns &struct class pointer on success, or ERR_PTR() on error.
 *
 * Note, the pointer created here is to be destroyed when finished by
 * making a call to class_destroy().
 */
__unsafe struct class *class_create(const char *name)
{
	struct class *cls;
	int retval;

	cls = kzalloc_obj(*cls);
	if (!cls) {
		retval = -ENOMEM;
		goto error;
	}

	cls->name = name;
	cls->class_release = class_create_release;

	retval = class_register(cls);
	if (retval)
		goto error;

	return cls;

error:
	kfree(cls);
	return ERR_PTR(retval);
}
EXPORT_SYMBOL_GPL(class_create);

/**
 * class_destroy - destroys a struct class structure
 * @cls: pointer to the struct class that is to be destroyed
 *
 * Note, the pointer to be destroyed must have been created with a call
 * to class_create().
 */
void class_destroy(const struct class *cls)
{
	if (IS_ERR_OR_NULL(cls))
		return;

	class_unregister(cls);
}
EXPORT_SYMBOL_GPL(class_destroy);

__unsafe static __always_inline void
class_dev_iter_zero(struct class_dev_iter *iter)
{
	memset(iter, 0, sizeof(*iter));
}

/**
 * class_dev_iter_init - initialize class device iterator
 * @iter: class iterator to initialize
 * @class: the class we wanna iterate over
 * @start: the device to start iterating from, if any
 * @type: device_type of the devices to iterate over, NULL for all
 *
 * Initialize class iterator @iter such that it iterates over devices
 * of @class.  If @start is set, the list iteration will start there,
 * otherwise if it is NULL, the iteration starts at the beginning of
 * the list.
 */
void class_dev_iter_init(struct class_dev_iter *iter, const struct class *class,
			 const struct device *__safec_nullable start,
			 const struct device_type *__safec_nullable type)
{
	struct subsys_private *__safec_nullable sp = class_to_subsys(class);
	struct klist_node *__safec_nullable start_knode = NULL;

	class_dev_iter_zero(iter);
	if (!sp) {
		pr_crit("%s: class %p was not registered yet\n",
			(const char *__null_terminated)__func__, class);
		return;
	}

	if (start)
		start_knode = &device_priv(start)->knode_class;
	class_klist_iter_init_node(sp, &iter->ki, start_knode);
	iter->type = type;
	iter->sp = sp;
}
EXPORT_SYMBOL_GPL(class_dev_iter_init);

__unsafe static __always_inline bool
class_dev_matches_type(const struct class_dev_iter *iter, const struct device *dev)
{
	return !iter->type || iter->type == dev->type;
}

/**
 * class_dev_iter_next - iterate to the next device
 * @iter: class iterator to proceed
 *
 * Proceed @iter to the next device and return it.  Returns NULL if
 * iteration is complete.
 *
 * The returned device is referenced and won't be released till
 * iterator is proceed to the next device or exited.  The caller is
 * free to do whatever it wants to do with the device including
 * calling back into class code.
 */
struct device *__safec_nullable class_dev_iter_next(struct class_dev_iter *iter)
{
	struct klist_node *__safec_nullable knode;
	struct device *dev;

	if (!iter->sp)
		return NULL;

	while (1) {
		knode = klist_next(&iter->ki);
		if (!knode)
			return NULL;
		dev = klist_class_to_dev(knode);
		if (class_dev_matches_type(iter, dev))
			return dev;
	}
}
EXPORT_SYMBOL_GPL(class_dev_iter_next);

/**
 * class_dev_iter_exit - finish iteration
 * @iter: class iterator to finish
 *
 * Finish an iteration.  Always call this function after iteration is
 * complete whether the iteration ran till the end or not.
 */
void class_dev_iter_exit(struct class_dev_iter *iter)
{
	struct subsys_private *__safec_nullable sp;

	klist_iter_exit(&iter->ki);
	__unsafe { sp = iter->sp; }
	class_subsys_put(sp);
}
EXPORT_SYMBOL_GPL(class_dev_iter_exit);

int class_for_each_device(const struct class *class,
			  const struct device *__safec_nullable start,
			  void *__safec_nullable data, device_iter_t fn)
{
	struct subsys_private *__safec_nullable sp = class_to_subsys(class);
	struct class_dev_iter iter;
	struct device *__safec_nullable dev;
	int error = 0;

	if (!class)
		return -EINVAL;
	if (!sp) {
		WARN(1, "%s called for class '%s' before it was registered",
		     (const char *__null_terminated)__func__, class->name);
		return -EINVAL;
	}

	class_dev_iter_init(&iter, class, start, NULL);
	while ((dev = class_dev_iter_next(&iter))) {
		__unsafe {
			error = fn(dev, data);
		}
		if (error)
			break;
	}
	class_dev_iter_exit(&iter);
	class_subsys_put(sp);

	return error;
}
EXPORT_SYMBOL_GPL(class_for_each_device);

/**
 * class_find_device - device iterator for locating a particular device
 * @class: the class we're iterating
 * @start: Device to begin with
 * @data: data for the match function
 * @match: function to check device
 *
 * This is similar to the class_for_each_dev() function above, but it
 * returns a reference to a device that is 'found' for later use, as
 * determined by the @match callback.
 *
 * The callback should return 0 if the device doesn't match and non-zero
 * if it does.  If the callback returns non-zero, this function will
 * return to the caller and not iterate over any more devices.
 *
 * Note, you will need to drop the reference with put_device() after use.
 *
 * @match is allowed to do anything including calling back into class
 * code.  There's no locking restriction.
 */
__unsafe struct device *__safec_nullable
class_find_device(const struct class *class,
		  const struct device *__safec_nullable start,
		  const void *__safec_nullable data, device_match_t match)
{
	struct subsys_private *__safec_nullable sp = class_to_subsys(class);
	struct class_dev_iter iter;
	struct device *__safec_nullable dev = NULL;

	if (!class)
		return NULL;
	if (!sp) {
		WARN(1, "%s called for class '%s' before it was registered",
		     (const char *__null_terminated)__func__, class->name);
		return NULL;
	}

	class_dev_iter_init(&iter, class, start, NULL);
	while ((dev = class_dev_iter_next(&iter))) {
		if (match(dev, data)) {
			get_device(dev);
			break;
		}
	}
	class_dev_iter_exit(&iter);
	class_subsys_put(sp);

	return dev;
}
EXPORT_SYMBOL_GPL(class_find_device);

int class_interface_register(struct class_interface *class_intf)
{
	struct subsys_private *__safec_nullable sp;
	const struct class *parent;
	struct class_dev_iter iter;
	struct device *__safec_nullable dev;

	if (!class_intf)
		return -ENODEV;
	__unsafe { parent = class_intf->class; }
	if (!parent)
		return -ENODEV;

	sp = class_to_subsys(parent);
	if (!sp)
		return -EINVAL;

	/*
	 * Reference in sp is now incremented and will be dropped when
	 * the interface is removed in the call to class_interface_unregister()
	 */

	mutex_lock(&sp->mutex);
	list_add_tail(&class_intf->node, &sp->interfaces);
	if (class_intf->add_dev) {
		class_dev_iter_init(&iter, parent, NULL, NULL);
		while ((dev = class_dev_iter_next(&iter)))
			class_intf->add_dev(dev);
		class_dev_iter_exit(&iter);
	}
	mutex_unlock(&sp->mutex);

	return 0;
}
EXPORT_SYMBOL_GPL(class_interface_register);

void class_interface_unregister(struct class_interface *class_intf)
{
	struct subsys_private *__safec_nullable sp;
	const struct class *parent;
	struct class_dev_iter iter;
	struct device *__safec_nullable dev;

	__unsafe { parent = class_intf->class; }
	if (!parent)
		return;

	sp = class_to_subsys(parent);
	if (!sp)
		return;

	mutex_lock(&sp->mutex);
	list_del_init(&class_intf->node);
	if (class_intf->remove_dev) {
		class_dev_iter_init(&iter, parent, NULL, NULL);
		while ((dev = class_dev_iter_next(&iter)))
			class_intf->remove_dev(dev);
		class_dev_iter_exit(&iter);
	}
	mutex_unlock(&sp->mutex);

	/*
	 * Decrement the reference count twice, once for the class_to_subsys()
	 * call in the start of this function, and the second one from the
	 * reference increment in class_interface_register()
	 */
	class_subsys_put(sp);
	class_subsys_put(sp);
}
EXPORT_SYMBOL_GPL(class_interface_unregister);

__unsafe ssize_t show_class_attr_string(const struct class *class,
					const struct class_attribute *attr,
					char *buf)
{
	struct class_attribute_string *cs;

	cs = container_of(attr, struct class_attribute_string, attr);
	return sysfs_emit(buf, "%s\n",
			  __unsafe_forge_null_terminated(const char *, cs->str));
}

EXPORT_SYMBOL_GPL(show_class_attr_string);

struct class_compat {
	struct kobject *_Unchecked kobj;
};

static inline struct kobject *class_compat_kobj(struct class_compat *cls)
{
	__unsafe { return cls->kobj; }
}

/**
 * class_compat_register - register a compatibility class
 * @name: the name of the class
 *
 * Compatibility class are meant as a temporary user-space compatibility
 * workaround when converting a family of class devices to a bus devices.
 */
__unsafe struct class_compat *class_compat_register(const char *name)
{
	struct class_compat *cls;
	struct kset *__safec_nullable ks;

	ks = class_kset;
	if (!ks)
		return NULL;

	cls = kmalloc_obj(struct class_compat);
	if (!cls)
		return NULL;
	cls->kobj = kobject_create_and_add(name, &ks->kobj);
	if (!cls->kobj) {
		kfree(cls);
		return NULL;
	}
	return cls;
}
EXPORT_SYMBOL_GPL(class_compat_register);

/**
 * class_compat_unregister - unregister a compatibility class
 * @cls: the class to unregister
 */
__unsafe void class_compat_unregister(struct class_compat *cls)
{
	kobject_put(class_compat_kobj(cls));
	kfree(cls);
}
EXPORT_SYMBOL_GPL(class_compat_unregister);

/**
 * class_compat_create_link - create a compatibility class device link to
 *			      a bus device
 * @cls: the compatibility class
 * @dev: the target bus device
 */
__unsafe int class_compat_create_link(struct class_compat *cls, struct device *dev)
{
	return sysfs_create_link(class_compat_kobj(cls), &dev->kobj,
				 dev_name(dev));
}
EXPORT_SYMBOL_GPL(class_compat_create_link);

/**
 * class_compat_remove_link - remove a compatibility class device link to
 *			      a bus device
 * @cls: the compatibility class
 * @dev: the target bus device
 */
__unsafe void class_compat_remove_link(struct class_compat *cls, struct device *dev)
{
	sysfs_remove_link(class_compat_kobj(cls), dev_name(dev));
}
EXPORT_SYMBOL_GPL(class_compat_remove_link);

/**
 * class_is_registered - determine if at this moment in time, a class is
 *			 registered in the driver core or not.
 * @class: the class to check
 *
 * Returns a boolean to state if the class is registered in the driver core
 * or not.  Note that the value could switch right after this call is made,
 * so only use this in places where you "know" it is safe to do so (usually
 * to determine if the specific class has been registered yet or not).
 *
 * Be careful in using this.
 */
bool class_is_registered(const struct class *class)
{
	struct subsys_private *__safec_nullable sp = class_to_subsys(class);
	bool is_initialized = false;

	if (sp) {
		is_initialized = true;
		class_subsys_put(sp);
	}
	return is_initialized;
}
EXPORT_SYMBOL_GPL(class_is_registered);

int __init classes_init(void)
{
	class_kset = kset_create_and_add("class", NULL, NULL);
	if (!class_kset)
		return -ENOMEM;
	return 0;
}

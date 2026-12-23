// SPDX-License-Identifier: GPL-2.0
/*
 * attribute_container.c - implementation of a simple container for classes
 *
 * Copyright (c) 2005 - James Bottomley <James.Bottomley@steeleye.com>
 *
 * The basic idea here is to enable a device to be attached to an
 * aritrary numer of classes without having to allocate storage for them.
 * Instead, the contained classes select the devices they need to attach
 * to via a matching function.
 */

#include <linux/attribute_container.h>
#include <linux/device.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>

#include "base.h"

/* This is a private structure used to tie the classdev and the
 * container .. it should never be visible outside this file */
struct internal_container {
	struct klist_node node;
	struct attribute_container *_Unchecked cont;
	struct device classdev;
};

__unsafe static __always_inline struct internal_container *
to_ic_node(struct klist_node *n)
{
	return container_of(n, struct internal_container, node);
}

__unsafe static __always_inline struct internal_container *
to_ic_dev(struct device *dev)
{
	return container_of(dev, struct internal_container, classdev);
}

static void internal_container_klist_get(struct klist_node *n)
{
	struct internal_container *ic = to_ic_node(n);
	get_device(&ic->classdev);
}

static void internal_container_klist_put(struct klist_node *n)
{
	struct internal_container *ic = to_ic_node(n);
	put_device(&ic->classdev);
}


/**
 * attribute_container_classdev_to_container - given a classdev, return the container
 *
 * @classdev: the class device created by attribute_container_add_device.
 *
 * Returns the container associated with this classdev.
 */
struct attribute_container *
attribute_container_classdev_to_container(struct device *classdev)
{
	struct internal_container *ic = to_ic_dev(classdev);

	__unsafe {
		return ic->cont;
	}
}
EXPORT_SYMBOL_GPL(attribute_container_classdev_to_container);

__unsafe static LIST_HEAD(attribute_container_list);

__unsafe static DEFINE_MUTEX(attribute_container_mutex);

__unsafe static __always_inline struct attribute_container *__safec_nullable
ac_next(struct attribute_container *__safec_nullable cur)
{
	struct list_head *next = cur ? cur->node.next : attribute_container_list.next;

	if (list_is_head(next, &attribute_container_list))
		return NULL;
	return list_entry(next, struct attribute_container, node);
}

static __always_inline struct internal_container *__safec_nullable
ic_next(struct klist_iter *iter)
{
	struct klist_node *__safec_nullable n = klist_next(iter);

	if (n)
		return to_ic_node(n);
	klist_iter_exit(iter);
	return NULL;
}

__unsafe static __always_inline int ac_no_classdevs(struct attribute_container *cont)
{
	return attribute_container_no_classdevs(cont);
}

__unsafe static __always_inline struct device *__safec_nullable
dev_parent(struct device *dev)
{
	return dev->parent;
}

__unsafe static __always_inline int ac_match(struct attribute_container *cont,
					     struct device *dev)
{
	return cont->match(cont, dev);
}

__unsafe static __always_inline int ac_call_trigger(
	int (*fn)(struct attribute_container *, struct device *, struct device *),
	struct attribute_container *cont, struct device *dev,
	struct device *__safec_nullable cdev)
{
	return fn(cont, dev, cdev);
}

__unsafe static __always_inline struct internal_container *__safec_nullable
alloc_internal_container(struct attribute_container *cont)
{
	return kzalloc_obj(struct internal_container);
}

static __always_inline unsigned long ac_ic_addr(const struct internal_container *ic)
{
	return (unsigned long)ic;
}

__unsafe static __always_inline void ac_release_ic_and_parent(struct device *classdev)
{
	struct internal_container *ic = to_ic_dev(classdev);
	struct device *__safec_nullable dev = dev_parent(classdev);

	kfree(ic);
	if (dev)
		put_device(dev);
}

static void attribute_container_release(struct device *classdev);

__unsafe static __always_inline void ac_attach_ic_dev(struct internal_container *ic,
						       struct device *dev,
						       struct attribute_container *cont)
{
	ic->classdev.parent = get_device(dev);
	ic->classdev.class = cont->class;
	cont->class->dev_release = attribute_container_release;
	dev_set_name(&ic->classdev, "%s", dev_name(dev));
}

__unsafe static __always_inline struct device *
ac_find_ic_dev(struct attribute_container *cont, struct device *dev)
{
	struct device *__safec_nullable cdev = NULL;
	struct internal_container *__safec_nullable ic;
	struct klist_iter iter;

	for (klist_iter_init(&cont->containers, &iter); (ic = ic_next(&iter)); ) {
		if (dev_parent(&ic->classdev) == dev) {
			cdev = &ic->classdev;
			klist_iter_exit(&iter);
			break;
		}
	}

	if (!cdev)
		return __unsafe_forge_single(struct device *, 0);
	return cdev;
}

__unsafe static __always_inline void
ac_init_ic_dev(struct internal_container *ic, struct attribute_container *cont)
{
	ic->cont = cont;
	device_initialize(&ic->classdev);
}

__unsafe static __always_inline int ac_add_dev_attrs(struct device *classdev,
						     const struct attribute_container *cont)
{
	struct device_attribute *_Unchecked *attrs = cont->attrs;
	int i, error;

	BUG_ON(attrs && cont->grp);

	if (!attrs && !cont->grp)
		return 0;

	if (cont->grp)
		return sysfs_create_group(&classdev->kobj, cont->grp);

	for (i = 0; attrs[i]; i++) {
		sysfs_attr_init(&attrs[i]->attr);
		error = device_create_file(classdev, attrs[i]);
		if (error)
			return error;
	}

	return 0;
}

__unsafe static __always_inline void ac_remove_dev_attrs(struct device *classdev,
							 const struct attribute_container *cont)
{
	struct device_attribute *_Unchecked *attrs = cont->attrs;
	int i;

	if (!attrs && !cont->grp)
		return;

	if (cont->grp) {
		sysfs_remove_group(&classdev->kobj, cont->grp);
		return;
	}

	for (i = 0; attrs[i]; i++)
		device_remove_file(classdev, attrs[i]);
}

__unsafe static __always_inline int ac_add_classdev_attrs(struct device *classdev)
{
	return ac_add_dev_attrs(classdev,
				attribute_container_classdev_to_container(classdev));
}

__unsafe static __always_inline void ac_remove_classdev_attrs(struct device *classdev)
{
	ac_remove_dev_attrs(classdev,
			    attribute_container_classdev_to_container(classdev));
}

/**
 * attribute_container_register - register an attribute container
 *
 * @cont: The container to register.  This must be allocated by the
 *        callee and should also be zeroed by it.
 */
void
attribute_container_register(struct attribute_container *cont)
{
	INIT_LIST_HEAD(&cont->node);
	klist_init(&cont->containers, internal_container_klist_get,
		   internal_container_klist_put);

	mutex_lock(&attribute_container_mutex);
	list_add_tail(&cont->node, &attribute_container_list);
	mutex_unlock(&attribute_container_mutex);
}
EXPORT_SYMBOL_GPL(attribute_container_register);

/**
 * attribute_container_unregister - remove a container registration
 *
 * @cont: previously registered container to remove
 */
int
attribute_container_unregister(struct attribute_container *cont)
{
	int retval = -EBUSY;

	mutex_lock(&attribute_container_mutex);
	spin_lock(&cont->containers.k_lock);
	if (!list_empty(&cont->containers.k_list))
		goto out;
	retval = 0;
	list_del(&cont->node);
 out:
	spin_unlock(&cont->containers.k_lock);
	mutex_unlock(&attribute_container_mutex);
	return retval;

}
EXPORT_SYMBOL_GPL(attribute_container_unregister);

/* private function used as class release */
static void attribute_container_release(struct device *classdev)
{
	ac_release_ic_and_parent(classdev);
}

/**
 * attribute_container_add_device - see if any container is interested in dev
 *
 * @dev: device to add attributes to
 * @fn:	 function to trigger addition of class device.
 *
 * This function allocates storage for the class device(s) to be
 * attached to dev (one for each matching attribute_container).  If no
 * fn is provided, the code will simply register the class device via
 * device_add.  If a function is provided, it is expected to add
 * the class device at the appropriate time.  One of the things that
 * might be necessary is to allocate and initialise the classdev and
 * then add it a later time.  To do this, call this routine for
 * allocation and initialisation and then use
 * attribute_container_device_trigger() to call device_add() on
 * it.  Note: after this, the class device contains a reference to dev
 * which is not relinquished until the release of the classdev.
 */
__unsafe static __always_inline void
__safec_ac_add_device_impl(struct device *dev,
			   int (*fn)(struct attribute_container *,
				     struct device *,
				     struct device *))
{
	struct attribute_container *__safec_nullable cont;

	mutex_lock(&attribute_container_mutex);
	for (cont = ac_next(NULL); cont; cont = ac_next(cont)) {
		struct internal_container *ic;

		if (ac_no_classdevs(cont))
			continue;

		if (!ac_match(cont, dev))
			continue;

		ic = alloc_internal_container(cont);
		if (!ic) {
			dev_err(dev, "failed to allocate class container\n");
			continue;
		}

		ac_init_ic_dev(ic, cont);
		ac_attach_ic_dev(ic, dev, cont);
		if (fn)
			ac_call_trigger(fn, cont, dev, &ic->classdev);
		else
			attribute_container_add_class_device(&ic->classdev);
		klist_add_tail(&ic->node, &cont->containers);
	}
	mutex_unlock(&attribute_container_mutex);
}

void
attribute_container_add_device(struct device *dev,
			       int (*fn)(struct attribute_container *,
					 struct device *,
					 struct device *))
{
	__safec_ac_add_device_impl(dev, fn);
}


/**
 * attribute_container_remove_device - make device eligible for removal.
 *
 * @dev:  The generic device
 * @fn:	  A function to call to remove the device
 *
 * This routine triggers device removal.  If fn is NULL, then it is
 * simply done via device_unregister (note that if something
 * still has a reference to the classdev, then the memory occupied
 * will not be freed until the classdev is released).  If you want a
 * two phase release: remove from visibility and then delete the
 * device, then you should use this routine with a fn that calls
 * device_del() and then use attribute_container_device_trigger()
 * to do the final put on the classdev.
 */
void
attribute_container_remove_device(struct device *dev,
				  void (*fn)(struct attribute_container *,
					     struct device *,
					     struct device *))
{
	struct attribute_container *__safec_nullable cont;

	mutex_lock(&attribute_container_mutex);
	for (cont = ac_next(NULL); cont; cont = ac_next(cont)) {
		struct internal_container *__safec_nullable ic;
		struct klist_iter iter;

		if (ac_no_classdevs(cont))
			continue;

		if (!ac_match(cont, dev))
			continue;

		for (klist_iter_init(&cont->containers, &iter); (ic = ic_next(&iter)); ) {
			if (dev != dev_parent(&ic->classdev))
				continue;
			klist_del(&ic->node);
			if (fn)
				fn(cont, dev, &ic->classdev);
			else {
				attribute_container_remove_attrs(&ic->classdev);
				device_unregister(&ic->classdev);
			}
		}
	}
	mutex_unlock(&attribute_container_mutex);
}

static int
do_attribute_container_device_trigger_safe(struct device *dev,
					   struct attribute_container *cont,
					   int (*fn)(struct attribute_container *,
						     struct device *, struct device *),
					   int (*undo)(struct attribute_container *,
						       struct device *, struct device *))
{
	int ret;
	struct internal_container *__safec_nullable ic;
	unsigned long failed_addr = 0;
	struct klist_iter iter;

	if (ac_no_classdevs(cont))
		return ac_call_trigger(fn, cont, dev, NULL);

	for (klist_iter_init(&cont->containers, &iter); (ic = ic_next(&iter)); ) {
		if (dev == dev_parent(&ic->classdev)) {
			ret = fn(cont, dev, &ic->classdev);
			if (ret) {
				failed_addr = ac_ic_addr(ic);
				klist_iter_exit(&iter);
				goto fail;
			}
		}
	}
	return 0;

fail:
	if (!undo)
		return ret;

	/* Attempt to undo the work partially done. */
	for (klist_iter_init(&cont->containers, &iter); (ic = ic_next(&iter)); ) {
		if (ac_ic_addr(ic) == failed_addr) {
			klist_iter_exit(&iter);
			break;
		}
		if (dev == dev_parent(&ic->classdev))
			undo(cont, dev, &ic->classdev);
	}
	return ret;
}

/**
 * attribute_container_device_trigger_safe - execute a trigger for each
 * matching classdev or fail all of them.
 *
 * @dev:  The generic device to run the trigger for
 * @fn:   the function to execute for each classdev.
 * @undo: A function to undo the work previously done in case of error
 *
 * This function is a safe version of
 * attribute_container_device_trigger. It stops on the first error and
 * undo the partial work that has been done, on previous classdev.  It
 * is guaranteed that either they all succeeded, or none of them
 * succeeded.
 */
int
attribute_container_device_trigger_safe(struct device *dev,
					int (*fn)(struct attribute_container *,
						  struct device *,
						  struct device *),
					int (*undo)(struct attribute_container *,
						    struct device *,
						    struct device *))
{
	struct attribute_container *__safec_nullable cont, *__safec_nullable failed = NULL;
	int ret = 0;

	mutex_lock(&attribute_container_mutex);

	for (cont = ac_next(NULL); cont; cont = ac_next(cont)) {

		if (!ac_match(cont, dev))
			continue;

		ret = do_attribute_container_device_trigger_safe(dev, cont,
								 fn, undo);
		if (ret) {
			failed = cont;
			break;
		}
	}

	if (ret && !WARN_ON(!undo)) {
		for (cont = ac_next(NULL); cont; cont = ac_next(cont)) {

			if (failed == cont)
				break;

			if (!ac_match(cont, dev))
				continue;

			do_attribute_container_device_trigger_safe(dev, cont,
								   undo, NULL);
		}
	}

	mutex_unlock(&attribute_container_mutex);
	return ret;

}

/**
 * attribute_container_device_trigger - execute a trigger for each matching classdev
 *
 * @dev:  The generic device to run the trigger for
 * @fn:   the function to execute for each classdev.
 *
 * This function is for executing a trigger when you need to know both
 * the container and the classdev.
 */
void
attribute_container_device_trigger(struct device *dev,
				   int (*fn)(struct attribute_container *,
					     struct device *,
					     struct device *))
{
	struct attribute_container *__safec_nullable cont;

	mutex_lock(&attribute_container_mutex);
	for (cont = ac_next(NULL); cont; cont = ac_next(cont)) {
		struct internal_container *__safec_nullable ic;
		struct klist_iter iter;

		if (!ac_match(cont, dev))
			continue;

		if (ac_no_classdevs(cont)) {
			ac_call_trigger(fn, cont, dev, NULL);
			continue;
		}

		for (klist_iter_init(&cont->containers, &iter); (ic = ic_next(&iter)); ) {
			if (dev == dev_parent(&ic->classdev))
				fn(cont, dev, &ic->classdev);
		}
	}
	mutex_unlock(&attribute_container_mutex);
}

/**
 * attribute_container_add_attrs - add attributes
 *
 * @classdev: The class device
 *
 * This simply creates all the class device sysfs files from the
 * attributes listed in the container
 */
int
attribute_container_add_attrs(struct device *classdev)
{
	return ac_add_classdev_attrs(classdev);
}

/**
 * attribute_container_add_class_device - same function as device_add
 *
 * @classdev:	the class device to add
 *
 * This performs essentially the same function as device_add except for
 * attribute containers, namely add the classdev to the system and then
 * create the attribute files
 */
int
attribute_container_add_class_device(struct device *classdev)
{
	int error = device_add(classdev);

	if (error)
		return error;

	error = attribute_container_add_attrs(classdev);
	if (error)
		device_del(classdev);

	return error;
}

/**
 * attribute_container_remove_attrs - remove any attribute files
 *
 * @classdev: The class device to remove the files from
 *
 */
void
attribute_container_remove_attrs(struct device *classdev)
{
	ac_remove_classdev_attrs(classdev);
}

/**
 * attribute_container_class_device_del - equivalent of class_device_del
 *
 * @classdev: the class device
 *
 * This function simply removes all the attribute files and then calls
 * device_del.
 */
void
attribute_container_class_device_del(struct device *classdev)
{
	attribute_container_remove_attrs(classdev);
	device_del(classdev);
}

struct device *
attribute_container_find_class_device(struct attribute_container *cont,
				      struct device *dev)
{
	return ac_find_ic_dev(cont, dev);
}
EXPORT_SYMBOL_GPL(attribute_container_find_class_device);

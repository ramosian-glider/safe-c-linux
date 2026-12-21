// SPDX-License-Identifier: GPL-2.0
/*
 * driver.c - centralized device driver management
 *
 * Copyright (c) 2002-3 Patrick Mochel
 * Copyright (c) 2002-3 Open Source Development Labs
 * Copyright (c) 2007 Greg Kroah-Hartman <gregkh@suse.de>
 * Copyright (c) 2007 Novell Inc.
 */

#include <linux/device/driver.h>
#include <linux/device.h>
#include <linux/module.h>
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include "base.h"

__unsafe static __always_inline struct driver_private *__safec_nullable
driver_priv_opt(const struct device_driver *drv)
{
	return drv->p;
}

__unsafe static __always_inline const char *
driver_name(const struct device_driver *drv)
{
	return drv->name;
}

__unsafe static __always_inline const char *
bus_name(const struct bus_type *bus)
{
	return bus->name;
}

__unsafe static __always_inline int
driver_add_drv_groups(const struct device_driver *drv)
{
	if (drv->groups)
		return driver_add_groups(drv, drv->groups);
	return 0;
}

__unsafe static __always_inline void
driver_remove_drv_groups(const struct device_driver *drv)
{
	if (drv->groups)
		driver_remove_groups(drv, drv->groups);
}

__unsafe static __always_inline const struct bus_type *
driver_bus(const struct device_driver *drv)
{
	return drv->bus;
}

__unsafe static __always_inline void
driver_klist_init_node(const struct device_driver *drv, struct klist_iter *i,
		       struct device *__safec_nullable start)
{
	klist_iter_init_node(&drv->p->klist_devices, i,
			     start ? &device_priv(start)->knode_driver : NULL);
}

__unsafe static __always_inline int
driver_sysfs_create_file(const struct device_driver *drv,
			 const struct attribute *attr)
{
	return sysfs_create_file(&drv->p->kobj, attr);
}

__unsafe static __always_inline void
driver_sysfs_remove_file(const struct device_driver *drv,
			 const struct attribute *attr)
{
	sysfs_remove_file(&drv->p->kobj, attr);
}

__unsafe static __always_inline int
driver_sysfs_create_groups(const struct device_driver *drv,
			   const struct attribute_group *_Unchecked const *groups)
{
	return sysfs_create_groups(&drv->p->kobj, groups);
}

__unsafe static __always_inline void
driver_sysfs_remove_groups(const struct device_driver *drv,
			   const struct attribute_group *_Unchecked const *groups)
{
	sysfs_remove_groups(&drv->p->kobj, groups);
}

__unsafe static __always_inline void
driver_kobject_uevent(const struct device_driver *drv, enum kobject_action action)
{
	kobject_uevent(&drv->p->kobj, action);
}

static struct device *__safec_nullable next_device(struct klist_iter *i)
{
	struct klist_node *__safec_nullable n = klist_next(i);
	struct device *__safec_nullable dev = NULL;
	struct device_private *dev_prv;

	if (n) {
		dev_prv = to_device_private_driver(n);
		__unsafe {
			dev = dev_prv->device;
		}
	}
	return dev;
}

__unsafe static bool
driver_has_bus_ops_conflict(const struct device_driver *drv,
			    const struct bus_type *bus)
{
	return (bus->probe && drv->probe) ||
	       (bus->remove && drv->remove) ||
	       (bus->shutdown && drv->shutdown);
}

__unsafe static __always_inline struct device *__safec_nullable
driver_find_match(const struct device_driver *drv,
		  struct device *__safec_nullable start,
		  const void *__safec_nullable data,
		  device_match_t match)
{
	struct klist_iter i;
	struct device *__safec_nullable dev = NULL;

	driver_klist_init_node(drv, &i, start);
	while ((dev = next_device(&i))) {
		if (match(dev, data)) {
			get_device(dev);
			break;
		}
	}
	klist_iter_exit(&i);
	return dev;
}

/**
 * driver_for_each_device - Iterator for devices bound to a driver.
 * @drv: Driver we're iterating.
 * @start: Device to begin with
 * @data: Data to pass to the callback.
 * @fn: Function to call for each device.
 *
 * Iterate over the @drv's list of devices calling @fn for each one.
 */
int driver_for_each_device(struct device_driver *drv,
			   struct device *__safec_nullable start,
			   void *__safec_nullable data, device_iter_t fn)
{
	struct klist_iter i;
	struct device *__safec_nullable dev = NULL;
	int error = 0;

	if (!drv)
		return -EINVAL;

	driver_klist_init_node(drv, &i, start);
	while (!error && (dev = next_device(&i))) {
		__unsafe {
			error = fn(dev, data);
		}
	}
	klist_iter_exit(&i);
	return error;
}
EXPORT_SYMBOL_GPL(driver_for_each_device);

/**
 * driver_find_device - device iterator for locating a particular device.
 * @drv: The device's driver
 * @start: Device to begin with
 * @data: Data to pass to match function
 * @match: Callback function to check device
 *
 * This is similar to the driver_for_each_device() function above, but
 * it returns a reference to a device that is 'found' for later use, as
 * determined by the @match callback.
 *
 * The callback should return 0 if the device doesn't match and non-zero
 * if it does.  If the callback returns non-zero, this function will
 * return to the caller and not iterate over any more devices.
 */
struct device *__safec_nullable
driver_find_device(const struct device_driver *drv,
		   struct device *__safec_nullable start,
		   const void *__safec_nullable data,
		   device_match_t match)
{
	if (!drv || !driver_priv_opt(drv))
		return NULL;

	return driver_find_match(drv, start, data, match);
}
EXPORT_SYMBOL_GPL(driver_find_device);

/**
 * driver_create_file - create sysfs file for driver.
 * @drv: driver.
 * @attr: driver attribute descriptor.
 */
int driver_create_file(const struct device_driver *drv,
		       const struct driver_attribute *attr)
{
	int error;

	if (drv)
		error = driver_sysfs_create_file(drv, &attr->attr);
	else
		error = -EINVAL;
	return error;
}
EXPORT_SYMBOL_GPL(driver_create_file);

/**
 * driver_remove_file - remove sysfs file for driver.
 * @drv: driver.
 * @attr: driver attribute descriptor.
 */
void driver_remove_file(const struct device_driver *drv,
			const struct driver_attribute *attr)
{
	if (drv)
		driver_sysfs_remove_file(drv, &attr->attr);
}
EXPORT_SYMBOL_GPL(driver_remove_file);

int driver_add_groups(const struct device_driver *drv,
		      const struct attribute_group *_Unchecked const *groups)
{
	return driver_sysfs_create_groups(drv, groups);
}

void driver_remove_groups(const struct device_driver *drv,
			  const struct attribute_group *_Unchecked const *groups)
{
	driver_sysfs_remove_groups(drv, groups);
}

/**
 * driver_register - register driver with bus
 * @drv: driver to register
 *
 * We pass off most of the work to the bus_add_driver() call,
 * since most of the things we have to do deal with the bus
 * structures.
 */
int driver_register(struct device_driver *drv)
{
	const struct bus_type *bus = driver_bus(drv);
	int ret;
	struct device_driver *other;

	if (!bus_is_registered(bus)) {
		pr_err("Driver '%s' was unable to register with bus_type '%s' because the bus was not initialized.\n",
			   driver_name(drv), bus_name(bus));
		return -EINVAL;
	}

	if (driver_has_bus_ops_conflict(drv, bus))
		pr_warn("Driver '%s' needs updating - please use "
			"bus_type methods\n", driver_name(drv));

	other = driver_find(driver_name(drv), bus);
	if (other) {
		pr_err("Error: Driver '%s' is already registered, "
			"aborting...\n", driver_name(drv));
		return -EBUSY;
	}

	ret = bus_add_driver(drv);
	if (ret)
		return ret;
	ret = driver_add_drv_groups(drv);
	if (ret) {
		bus_remove_driver(drv);
		return ret;
	}
	driver_kobject_uevent(drv, KOBJ_ADD);
	deferred_probe_extend_timeout();

	return ret;
}
EXPORT_SYMBOL_GPL(driver_register);

/**
 * driver_unregister - remove driver from system.
 * @drv: driver.
 *
 * Again, we pass off most of the work to the bus-level call.
 */
void driver_unregister(struct device_driver *drv)
{
	if (!drv || !driver_priv_opt(drv)) {
		WARN(1, "Unexpected driver unregister!\n");
		return;
	}
	driver_remove_drv_groups(drv);
	bus_remove_driver(drv);
}
EXPORT_SYMBOL_GPL(driver_unregister);

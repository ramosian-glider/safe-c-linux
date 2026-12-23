// SPDX-License-Identifier: GPL-2.0
/*
 * Componentized device handling.
 */
#include <linux/component.h>
#include <linux/device.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/slab.h>
#include <linux/debugfs.h>

/**
 * DOC: overview
 *
 * The component helper allows drivers to collect a pile of sub-devices,
 * including their bound drivers, into an aggregate driver. Various subsystems
 * already provide functions to get hold of such components, e.g.
 * of_clk_get_by_name(). The component helper can be used when such a
 * subsystem-specific way to find a device is not available: The component
 * helper fills the niche of aggregate drivers for specific hardware, where
 * further standardization into a subsystem would not be practical. The common
 * example is when a logical device (e.g. a DRM display driver) is spread around
 * the SoC on various components (scanout engines, blending blocks, transcoders
 * for various outputs and so on).
 *
 * The component helper also doesn't solve runtime dependencies, e.g. for system
 * suspend and resume operations. See also :ref:`device links<device_link>`.
 *
 * Components are registered using component_add() and unregistered with
 * component_del(), usually from the driver's probe and disconnect functions.
 *
 * Aggregate drivers first assemble a component match list of what they need
 * using component_match_add(). This is then registered as an aggregate driver
 * using component_master_add_with_match(), and unregistered using
 * component_master_del().
 */

struct component;

struct component_match_array {
	void *_Unchecked data;
	int (*__safec_nullable compare)(struct device *, void *);
	int (*__safec_nullable compare_typed)(struct device *, int, void *);
	void (*__safec_nullable release)(struct device *, void *);
	struct component *_Unchecked __safec_nullable component;
	bool duplicate;
};

struct component_match {
	size_t alloc;
	size_t num;
	struct component_match_array *_Unchecked __safec_counted_by_or_null(alloc) compare;
};

struct aggregate_device {
	struct list_head node;
	bool bound;

	const struct component_master_ops *_Unchecked ops;
	struct device *_Unchecked parent;
	struct component_match *_Unchecked match;
};

struct component {
	struct list_head node;
	struct aggregate_device *_Unchecked __safec_nullable adev;
	bool bound;

	const struct component_ops *_Unchecked ops;
	int subcomponent;
	struct device *_Unchecked dev;
};

__unsafe static inline void *__safec_nullable drv_devres_open_group(struct device *dev,
							   const void *__safec_nullable id,
							   gfp_t gfp)
{
	return devres_open_group(dev, (void *)id, gfp);
}

__unsafe static inline void drv_devres_close_group(struct device *dev,
					  const void *__safec_nullable id)
{
	devres_close_group(dev, (void *)id);
}

__unsafe static inline void drv_devres_remove_group(struct device *dev,
					   const void *__safec_nullable id)
{
	devres_remove_group(dev, (void *)id);
}

__unsafe static inline int drv_devres_release_group(struct device *dev,
					   const void *__safec_nullable id)
{
	return devres_release_group(dev, (void *)id);
}

__unsafe static DEFINE_MUTEX(component_mutex);
__unsafe static LIST_HEAD(component_list);
__unsafe static LIST_HEAD(aggregate_devices);

#ifdef CONFIG_DEBUG_FS

struct safec_component_debugfs_box {
	struct dentry *_Unchecked __safec_nullable ptr;
};
__unsafe static struct safec_component_debugfs_box component_debugfs_dir_box;
#define component_debugfs_dir (component_debugfs_dir_box.ptr)

__unsafe static int component_devices_show(struct seq_file *s, void *data)
{
	struct aggregate_device *__single m = s->private;
	struct component_match *match = m->match;
	size_t count;
	size_t i;

	mutex_lock(&component_mutex);
	seq_printf(s, "%-50s %20s\n", "aggregate_device name", "status");
	seq_puts(s, "-----------------------------------------------------------------------\n");
	seq_printf(s, "%-50s %20s\n\n",
		   dev_name(m->parent), m->bound ? "bound" : "not bound");

	seq_printf(s, "%-50s %20s\n", "device name", "status");
	seq_puts(s, "-----------------------------------------------------------------------\n");
	count = min(match->num, match->alloc);
	for (i = 0; i < count; i++) {
		struct component *__safec_nullable component = match->compare[i].component;

		seq_printf(s, "%-50s %20s\n",
			   component ? dev_name(component->dev) : "(unknown)",
			   component ? (component->bound ? "bound" : "not bound") : "not registered");
	}
	mutex_unlock(&component_mutex);

	return 0;
}

DEFINE_SHOW_ATTRIBUTE(component_devices);

static int __init component_debug_init(void)
{
	component_debugfs_dir = debugfs_create_dir("device_component", NULL);

	return 0;
}

core_initcall(component_debug_init);

static void component_debugfs_add(struct aggregate_device *m)
{
	debugfs_create_file(dev_name(m->parent), 0444, component_debugfs_dir, m,
			    &component_devices_fops);
}

static void component_debugfs_del(struct aggregate_device *m)
{
	debugfs_lookup_and_remove(dev_name(m->parent), component_debugfs_dir);
}

#else

static void component_debugfs_add(struct aggregate_device *m)
{ }

static void component_debugfs_del(struct aggregate_device *m)
{ }

#endif

__unsafe static struct aggregate_device *__safec_nullable __aggregate_find(
	struct device *parent, const struct component_master_ops *__safec_nullable ops)
{
	struct aggregate_device *m;

	list_for_each_entry(m, &aggregate_devices, node)
		if (m->parent == parent && (!ops || m->ops == ops))
			return m;

	return NULL;
}

__unsafe static struct component *__safec_nullable find_component(struct aggregate_device *adev,
	struct component_match_array *mc)
{
	struct component *c;

	list_for_each_entry(c, &component_list, node) {
		if (c->adev && c->adev != adev)
			continue;

		if (mc->compare && mc->compare(c->dev, mc->data))
			return c;

		if (mc->compare_typed &&
		    mc->compare_typed(c->dev, c->subcomponent, mc->data))
			return c;
	}

	return NULL;
}

__unsafe static int find_components(struct aggregate_device *adev)
{
	struct component_match *match = adev->match;
	size_t count = min(match->num, match->alloc);
	size_t i;
	int ret = 0;

	/*
	 * Scan the array of match functions and attach
	 * any components which are found to this adev.
	 */
	for (i = 0; i < count; i++) {
		struct component_match_array *mc = &match->compare[i];
		struct component *__safec_nullable c;

		dev_dbg(adev->parent, "Looking for component %zu\n", i);

		if (mc->component)
			continue;

		c = find_component(adev, mc);
		if (!c) {
			ret = -ENXIO;
			break;
		}

		dev_dbg(adev->parent, "found component %s, duplicate %u\n",
			dev_name(c->dev), !!c->adev);

		/* Attach this component to the adev */
		mc->duplicate = !!c->adev;
		mc->component = c;
		c->adev = adev;
	}
	return ret;
}

/* Detach component from associated aggregate_device */
static void remove_component(struct aggregate_device *adev, struct component *c)
{
	__unsafe {
		struct component_match *match = adev->match;
		size_t count = min(match->num, match->alloc);
		size_t i;

		/* Detach the component from this adev. */
		for (i = 0; i < count; i++)
			if (match->compare[i].component == c)
				match->compare[i].component = NULL;
	}
}

/*
 * Try to bring up an aggregate device.  If component is NULL, we're interested
 * in this aggregate device, otherwise it's a component which must be present
 * to try and bring up the aggregate device.
 *
 * Returns 1 for successful bringup, 0 if not ready, or -ve errno.
 */
__unsafe static int try_to_bring_up_aggregate_device(struct aggregate_device *adev,
	struct component *__safec_nullable component)
{
	int ret;

	dev_dbg(adev->parent, "trying to bring up adev\n");

	if (find_components(adev)) {
		dev_dbg(adev->parent, "master has incomplete components\n");
		return 0;
	}

	if (component && component->adev != adev) {
		dev_dbg(adev->parent, "master is not for this component (%s)\n",
			dev_name(component->dev));
		return 0;
	}

	if (!drv_devres_open_group(adev->parent, adev, GFP_KERNEL))
		return -ENOMEM;

	/* Found all components */
	ret = adev->ops->bind(adev->parent);
	if (ret < 0) {
		drv_devres_release_group(adev->parent, NULL);
		if (ret != -EPROBE_DEFER)
			dev_info(adev->parent, "adev bind failed: %d\n", ret);
		return ret;
	}

	drv_devres_close_group(adev->parent, NULL);
	adev->bound = true;
	return 1;
}

__unsafe static int try_to_bring_up_masters(struct component *component)
{
	struct aggregate_device *adev;
	int ret = 0;

	list_for_each_entry(adev, &aggregate_devices, node) {
		if (!adev->bound) {
			ret = try_to_bring_up_aggregate_device(adev, component);
			if (ret != 0)
				break;
		}
	}

	return ret;
}

__unsafe static void take_down_aggregate_device(struct aggregate_device *adev)
{
	if (adev->bound) {
		adev->ops->unbind(adev->parent);
		drv_devres_release_group(adev->parent, adev);
		adev->bound = false;
	}
}

/**
 * component_compare_of - A common component compare function for of_node
 * @dev: component device
 * @data: @compare_data from component_match_add_release()
 *
 * A common compare function when compare_data is device of_node. e.g.
 * component_match_add_release(masterdev, &match, component_release_of,
 * component_compare_of, component_dev_of_node)
 */
int component_compare_of(struct device *dev, void *data)
{
	return device_match_of_node(dev, data);
}
EXPORT_SYMBOL_GPL(component_compare_of);

/**
 * component_release_of - A common component release function for of_node
 * @dev: component device
 * @data: @compare_data from component_match_add_release()
 *
 * About the example, Please see component_compare_of().
 */
__unsafe void component_release_of(struct device *dev, void *data)
{
	of_node_put(data);
}
EXPORT_SYMBOL_GPL(component_release_of);

/**
 * component_compare_dev - A common component compare function for dev
 * @dev: component device
 * @data: @compare_data from component_match_add_release()
 *
 * A common compare function when compare_data is struce device. e.g.
 * component_match_add(masterdev, &match, component_compare_dev, component_dev)
 */
__unsafe int component_compare_dev(struct device *dev, void *data)
{
	return dev == data;
}
EXPORT_SYMBOL_GPL(component_compare_dev);

/**
 * component_compare_dev_name - A common component compare function for device name
 * @dev: component device
 * @data: @compare_data from component_match_add_release()
 *
 * A common compare function when compare_data is device name string. e.g.
 * component_match_add(masterdev, &match, component_compare_dev_name,
 * "component_dev_name")
 */
int component_compare_dev_name(struct device *dev, void *data)
{
	return device_match_name(dev, data);
}
EXPORT_SYMBOL_GPL(component_compare_dev_name);

__unsafe static void devm_component_match_release(struct device *parent, void *res)
{
	struct component_match *__single match = res;
	size_t count = min(match->num, match->alloc);
	unsigned int i;

	for (i = 0; i < count; i++) {
		struct component_match_array *mc = &match->compare[i];

		if (mc->release)
			mc->release(parent, mc->data);
	}

	if (match->compare)
		kfree(match->compare);
}

__unsafe static int component_match_realloc(struct component_match *match, size_t num)
{
	struct component_match_array *__safec_nullable new;

	if (match->alloc == num)
		return 0;

	new = kmalloc_objs(*new, num);
	if (!new)
		return -ENOMEM;

	if (match->compare) {
		size_t copy_n = min(match->num, match->alloc);

		copy_n = min(copy_n, num);
		memcpy(new, match->compare, sizeof(*new) * copy_n);
		kfree(match->compare);
	}
	match->compare = new;
	match->alloc = num;

	return 0;
}

__unsafe static void __component_match_add(struct device *parent,
	struct component_match *_Unchecked *matchptr,
	void (*__safec_nullable release)(struct device *, void *),
	int (*__safec_nullable compare)(struct device *, void *),
	int (*__safec_nullable compare_typed)(struct device *, int, void *),
	void *compare_data)
{
	struct component_match *__single __safec_nullable match = *matchptr;

	if (IS_ERR(match))
		return;

	if (!match) {
		match = devres_alloc(devm_component_match_release,
				     sizeof(*match), GFP_KERNEL);
		if (!match) {
			*matchptr = __unsafe_forge_single(struct component_match *,
							  ERR_PTR(-ENOMEM));
			return;
		}

		devres_add(parent, match);
		*matchptr = match;
	}

	if (match->num >= match->alloc) {
		size_t new_size = match->alloc + 16;
		int ret;

		ret = component_match_realloc(match, new_size);
		if (ret) {
			*matchptr = __unsafe_forge_single(struct component_match *,
							  ERR_PTR(ret));
			return;
		}
	}

	if (match->num < match->alloc) {
		match->compare[match->num].compare = compare;
		match->compare[match->num].compare_typed = compare_typed;
		match->compare[match->num].release = release;
		match->compare[match->num].data = compare_data;
		match->compare[match->num].component = NULL;
		match->num++;
	}
}

/**
 * component_match_add_release - add a component match entry with release callback
 * @parent: parent device of the aggregate driver
 * @matchptr: pointer to the list of component matches
 * @release: release function for @compare_data
 * @compare: compare function to match against all components
 * @compare_data: opaque pointer passed to the @compare function
 *
 * Adds a new component match to the list stored in @matchptr, which the
 * aggregate driver needs to function. The list of component matches pointed to
 * by @matchptr must be initialized to NULL before adding the first match. This
 * only matches against components added with component_add().
 *
 * The allocated match list in @matchptr is automatically released using devm
 * actions, where upon @release will be called to free any references held by
 * @compare_data, e.g. when @compare_data is a &device_node that must be
 * released with of_node_put().
 *
 * See also component_match_add() and component_match_add_typed().
 */
void component_match_add_release(struct device *parent,
	struct component_match *_Unchecked *matchptr,
	void (*__safec_nullable release)(struct device *, void *),
	int (*compare)(struct device *, void *), void *compare_data)
{
	__component_match_add(parent, matchptr, release, compare, NULL,
			      compare_data);
}
EXPORT_SYMBOL(component_match_add_release);

/**
 * component_match_add_typed - add a component match entry for a typed component
 * @parent: parent device of the aggregate driver
 * @matchptr: pointer to the list of component matches
 * @compare_typed: compare function to match against all typed components
 * @compare_data: opaque pointer passed to the @compare function
 *
 * Adds a new component match to the list stored in @matchptr, which the
 * aggregate driver needs to function. The list of component matches pointed to
 * by @matchptr must be initialized to NULL before adding the first match. This
 * only matches against components added with component_add_typed().
 *
 * The allocated match list in @matchptr is automatically released using devm
 * actions.
 *
 * See also component_match_add_release() and component_match_add_typed().
 */
void component_match_add_typed(struct device *parent,
	struct component_match *_Unchecked *matchptr,
	int (*compare_typed)(struct device *, int, void *), void *compare_data)
{
	__component_match_add(parent, matchptr, NULL, NULL, compare_typed,
			      compare_data);
}
EXPORT_SYMBOL(component_match_add_typed);

__unsafe static void free_aggregate_device(struct aggregate_device *adev)
{
	struct component_match *__safec_nullable match = adev->match;
	size_t i;

	component_debugfs_del(adev);
	list_del(&adev->node);

	if (match) {
		size_t count = min(match->num, match->alloc);

		for (i = 0; i < count; i++) {
			struct component *__safec_nullable c = match->compare[i].component;
			if (c)
				c->adev = NULL;
		}
	}

	kfree(adev);
}

/**
 * component_master_add_with_match - register an aggregate driver
 * @parent: parent device of the aggregate driver
 * @ops: callbacks for the aggregate driver
 * @match: component match list for the aggregate driver
 *
 * Registers a new aggregate driver consisting of the components added to @match
 * by calling one of the component_match_add() functions. Once all components in
 * @match are available, it will be assembled by calling
 * &component_master_ops.bind from @ops. Must be unregistered by calling
 * component_master_del().
 */
__unsafe int component_master_add_with_match(struct device *parent,
	const struct component_master_ops *ops,
	struct component_match *match)
{
	struct aggregate_device *adev;
	int ret;

	/* Reallocate the match array for its true size */
	ret = component_match_realloc(match, match->num);
	if (ret)
		return ret;

	adev = kzalloc_obj(*adev);
	if (!adev)
		return -ENOMEM;

	adev->parent = parent;
	adev->ops = ops;
	adev->match = match;

	component_debugfs_add(adev);
	/* Add to the list of available aggregate devices. */
	mutex_lock(&component_mutex);
	list_add(&adev->node, &aggregate_devices);

	ret = try_to_bring_up_aggregate_device(adev, NULL);

	if (ret < 0)
		free_aggregate_device(adev);

	mutex_unlock(&component_mutex);

	return ret < 0 ? ret : 0;
}
EXPORT_SYMBOL_GPL(component_master_add_with_match);

/**
 * component_master_del - unregister an aggregate driver
 * @parent: parent device of the aggregate driver
 * @ops: callbacks for the aggregate driver
 *
 * Unregisters an aggregate driver registered with
 * component_master_add_with_match(). If necessary the aggregate driver is first
 * disassembled by calling &component_master_ops.unbind from @ops.
 */
void component_master_del(struct device *parent,
	const struct component_master_ops *ops)
{
	struct aggregate_device *__safec_nullable adev;

	mutex_lock(&component_mutex);
	adev = __aggregate_find(parent, ops);
	if (adev) {
		take_down_aggregate_device(adev);
		free_aggregate_device(adev);
	}
	mutex_unlock(&component_mutex);
}
EXPORT_SYMBOL_GPL(component_master_del);

bool component_master_is_bound(struct device *parent,
	const struct component_master_ops *ops)
{
	struct aggregate_device *__safec_nullable adev;
	bool bound = false;

	mutex_lock(&component_mutex);
	adev = __aggregate_find(parent, ops);
	if (adev)
		bound = adev->bound;
	mutex_unlock(&component_mutex);

	return bound;
}
EXPORT_SYMBOL_GPL(component_master_is_bound);

__unsafe static void component_unbind(struct component *component,
	struct aggregate_device *adev, void *data)
{
	if (WARN_ON(!component->bound))
		return;

	dev_dbg(adev->parent, "unbinding %s component %p (ops %ps)\n",
		dev_name(component->dev), component, component->ops);

	if (component->ops && component->ops->unbind)
		component->ops->unbind(component->dev, adev->parent, data);
	component->bound = false;

	/* Release all resources claimed in the binding of this component */
	drv_devres_release_group(component->dev, component);
}

/**
 * component_unbind_all - unbind all components of an aggregate driver
 * @parent: parent device of the aggregate driver
 * @data: opaque pointer, passed to all components
 *
 * Unbinds all components of the aggregate device by passing @data to their
 * &component_ops.unbind functions. Should be called from
 * &component_master_ops.unbind.
 */
void component_unbind_all(struct device *parent, void *data)
{
	struct aggregate_device *__safec_nullable adev;

	WARN_ON(!mutex_is_locked(&component_mutex));

	adev = __aggregate_find(parent, NULL);
	if (!adev)
		return;

	__unsafe {
		struct component_match *match = adev->match;
		/* Unbind components in reverse order */
		size_t i = min(match->num, match->alloc);

		while (i > 0) {
			i--;
			if (!match->compare[i].duplicate) {
				struct component *__safec_nullable c =
					match->compare[i].component;
				if (c)
					component_unbind(c, adev, data);
			}
		}
	}
}
EXPORT_SYMBOL_GPL(component_unbind_all);

__unsafe static int component_bind(struct component *component, struct aggregate_device *adev,
	void *data)
{
	int ret;

	/*
	 * Each component initialises inside its own devres group.
	 * This allows us to roll-back a failed component without
	 * affecting anything else.
	 */
	if (!drv_devres_open_group(adev->parent, NULL, GFP_KERNEL))
		return -ENOMEM;

	/*
	 * Also open a group for the device itself: this allows us
	 * to release the resources claimed against the sub-device
	 * at the appropriate moment.
	 */
	if (!drv_devres_open_group(component->dev, component, GFP_KERNEL)) {
		drv_devres_release_group(adev->parent, NULL);
		return -ENOMEM;
	}

	dev_dbg(adev->parent, "binding %s (ops %ps)\n",
		dev_name(component->dev), component->ops);

	ret = component->ops->bind(component->dev, adev->parent, data);
	if (!ret) {
		component->bound = true;

		/*
		 * Close the component device's group so that resources
		 * allocated in the binding are encapsulated for removal
		 * at unbind.  Remove the group on the DRM device as we
		 * can clean those resources up independently.
		 */
		drv_devres_close_group(component->dev, NULL);
		drv_devres_remove_group(adev->parent, NULL);

		dev_info(adev->parent, "bound %s (ops %ps)\n",
			 dev_name(component->dev), component->ops);
	} else {
		drv_devres_release_group(component->dev, NULL);
		drv_devres_release_group(adev->parent, NULL);

		if (ret != -EPROBE_DEFER)
			dev_err(adev->parent, "failed to bind %s (ops %ps): %d\n",
				dev_name(component->dev), component->ops, ret);
	}

	return ret;
}

/**
 * component_bind_all - bind all components of an aggregate driver
 * @parent: parent device of the aggregate driver
 * @data: opaque pointer, passed to all components
 *
 * Binds all components of the aggregate @dev by passing @data to their
 * &component_ops.bind functions. Should be called from
 * &component_master_ops.bind.
 */
int component_bind_all(struct device *parent, void *data)
{
	struct aggregate_device *__safec_nullable adev;
	int ret = 0;

	WARN_ON(!mutex_is_locked(&component_mutex));

	adev = __aggregate_find(parent, NULL);
	if (!adev)
		return -EINVAL;

	__unsafe {
		struct component_match *match = adev->match;
		size_t count = min(match->num, match->alloc);
		struct component *__safec_nullable c;
		size_t i;

		/* Bind components in match order */
		for (i = 0; i < count; i++)
			if (!match->compare[i].duplicate) {
				c = match->compare[i].component;
				if (!c)
					continue;
				ret = component_bind(c, adev, data);
				if (ret)
					break;
			}

		if (ret != 0) {
			for (; i > 0; i--)
				if (!match->compare[i - 1].duplicate) {
					c = match->compare[i - 1].component;
					if (c)
						component_unbind(c, adev, data);
				}
		}
	}

	return ret;
}
EXPORT_SYMBOL_GPL(component_bind_all);

__unsafe static int __component_add(struct device *dev, const struct component_ops *ops,
	int subcomponent)
{
	struct component *component;
	int ret;

	component = kzalloc_obj(*component);
	if (!component)
		return -ENOMEM;

	component->ops = ops;
	component->dev = dev;
	component->subcomponent = subcomponent;

	dev_dbg(dev, "adding component (ops %ps)\n", ops);

	mutex_lock(&component_mutex);
	list_add_tail(&component->node, &component_list);

	ret = try_to_bring_up_masters(component);
	if (ret < 0) {
		struct aggregate_device *__safec_nullable adev = component->adev;

		if (adev)
			remove_component(adev, component);
		list_del(&component->node);

		kfree(component);
	}
	mutex_unlock(&component_mutex);

	return ret < 0 ? ret : 0;
}

/**
 * component_add_typed - register a component
 * @dev: component device
 * @ops: component callbacks
 * @subcomponent: nonzero identifier for subcomponents
 *
 * Register a new component for @dev. Functions in @ops will be call when the
 * aggregate driver is ready to bind the overall driver by calling
 * component_bind_all(). See also &struct component_ops.
 *
 * @subcomponent must be nonzero and is used to differentiate between multiple
 * components registered on the same device @dev. These components are match
 * using component_match_add_typed().
 *
 * The component needs to be unregistered at driver unload/disconnect by
 * calling component_del().
 *
 * See also component_add().
 */
int component_add_typed(struct device *dev, const struct component_ops *ops,
	int subcomponent)
{
	if (WARN_ON(subcomponent == 0))
		return -EINVAL;

	return __component_add(dev, ops, subcomponent);
}
EXPORT_SYMBOL_GPL(component_add_typed);

/**
 * component_add - register a component
 * @dev: component device
 * @ops: component callbacks
 *
 * Register a new component for @dev. Functions in @ops will be called when the
 * aggregate driver is ready to bind the overall driver by calling
 * component_bind_all(). See also &struct component_ops.
 *
 * The component needs to be unregistered at driver unload/disconnect by
 * calling component_del().
 *
 * See also component_add_typed() for a variant that allows multiple different
 * components on the same device.
 */
int component_add(struct device *dev, const struct component_ops *ops)
{
	return __component_add(dev, ops, 0);
}
EXPORT_SYMBOL_GPL(component_add);

/**
 * component_del - unregister a component
 * @dev: component device
 * @ops: component callbacks
 *
 * Unregister a component added with component_add(). If the component is bound
 * into an aggregate driver, this will force the entire aggregate driver, including
 * all its components, to be unbound.
 */
__unsafe void component_del(struct device *dev, const struct component_ops *ops)
{
	struct component *c;
	struct component *__safec_nullable component = NULL;

	mutex_lock(&component_mutex);
	list_for_each_entry(c, &component_list, node)
		if (c->dev == dev && c->ops == ops) {
			list_del(&c->node);
			component = c;
			break;
		}

	if (component) {
		struct aggregate_device *__safec_nullable adev = component->adev;

		if (adev) {
			take_down_aggregate_device(adev);
			remove_component(adev, component);
		}
	}

	mutex_unlock(&component_mutex);

	WARN_ON(!component);
	if (component)
		kfree(component);
}
EXPORT_SYMBOL_GPL(component_del);

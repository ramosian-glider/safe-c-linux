// SPDX-License-Identifier: GPL-2.0+
/*
 * driver/base/topology.c - Populate sysfs with cpu topology information
 *
 * Written by: Zhang Yanmin, Intel Corporation
 *
 * Copyright (C) 2006, Intel Corp.
 *
 * All rights reserved.
 */
#include <linux/mm.h>
#include <linux/cpu.h>
#include <linux/module.h>
#include <linux/hardirq.h>
#include <linux/topology.h>

__unsafe static __always_inline struct device *
topology_kobj_to_dev(struct kobject *kobj)
{
	return kobj_to_dev(kobj);
}

#define define_id_show_func(name, fmt)					\
__unsafe static __always_inline ssize_t					\
topology_emit_##name(char *buf, int cpu)				\
{									\
	return sysfs_emit(buf, fmt "\n", topology_##name(cpu));		\
}									\
static ssize_t name##_show(struct device *dev,				\
			   struct device_attribute *attr, char *buf)	\
{									\
	return topology_emit_##name(buf, dev->id);			\
}

#define define_siblings_read_func(name, mask)					\
__unsafe static __always_inline void					\
topology_copy_##name##_mask(struct cpumask *dst, int cpu)		\
{									\
	cpumask_copy(dst, topology_##mask(cpu));			\
}										\
static ssize_t name##_read(struct file *file, struct kobject *kobj,		\
			   const struct bin_attribute *attr, char *buf,		\
			   loff_t off, size_t count)				\
{										\
	struct device *dev = topology_kobj_to_dev(kobj);			\
	cpumask_var_t mask;							\
	ssize_t n;								\
										\
	if (!alloc_cpumask_var(&mask, GFP_KERNEL))				\
		return -ENOMEM;							\
										\
	topology_copy_##name##_mask(mask, dev->id);				\
	n = cpumap_print_bitmask_to_buf(buf, mask, off, count);			\
	free_cpumask_var(mask);							\
										\
	return n;								\
}										\
										\
static ssize_t name##_list_read(struct file *file, struct kobject *kobj,	\
				const struct bin_attribute *attr, char *buf,	\
				loff_t off, size_t count)			\
{										\
	struct device *dev = topology_kobj_to_dev(kobj);			\
	cpumask_var_t mask;							\
	ssize_t n;								\
										\
	if (!alloc_cpumask_var(&mask, GFP_KERNEL))				\
		return -ENOMEM;							\
										\
	topology_copy_##name##_mask(mask, dev->id);				\
	n = cpumap_print_list_to_buf(buf, mask, off, count);			\
	free_cpumask_var(mask);							\
										\
	return n;								\
}

define_id_show_func(physical_package_id, "%d");
__unsafe static DEVICE_ATTR_RO(physical_package_id);

#ifdef TOPOLOGY_DIE_SYSFS
define_id_show_func(die_id, "%d");
__unsafe static DEVICE_ATTR_RO(die_id);
#endif

#ifdef TOPOLOGY_CLUSTER_SYSFS
define_id_show_func(cluster_id, "%d");
__unsafe static DEVICE_ATTR_RO(cluster_id);
#endif

define_id_show_func(core_id, "%d");
__unsafe static DEVICE_ATTR_RO(core_id);

define_id_show_func(ppin, "0x%llx");
__unsafe static DEVICE_ATTR_ADMIN_RO(ppin);

define_siblings_read_func(thread_siblings, sibling_cpumask);
static const BIN_ATTR_RO(thread_siblings, CPUMAP_FILE_MAX_BYTES);
static const BIN_ATTR_RO(thread_siblings_list, CPULIST_FILE_MAX_BYTES);

define_siblings_read_func(core_cpus, sibling_cpumask);
static const BIN_ATTR_RO(core_cpus, CPUMAP_FILE_MAX_BYTES);
static const BIN_ATTR_RO(core_cpus_list, CPULIST_FILE_MAX_BYTES);

define_siblings_read_func(core_siblings, core_cpumask);
static const BIN_ATTR_RO(core_siblings, CPUMAP_FILE_MAX_BYTES);
static const BIN_ATTR_RO(core_siblings_list, CPULIST_FILE_MAX_BYTES);

#ifdef TOPOLOGY_CLUSTER_SYSFS
define_siblings_read_func(cluster_cpus, cluster_cpumask);
static const BIN_ATTR_RO(cluster_cpus, CPUMAP_FILE_MAX_BYTES);
static const BIN_ATTR_RO(cluster_cpus_list, CPULIST_FILE_MAX_BYTES);
#endif

#ifdef TOPOLOGY_DIE_SYSFS
define_siblings_read_func(die_cpus, die_cpumask);
static const BIN_ATTR_RO(die_cpus, CPUMAP_FILE_MAX_BYTES);
static const BIN_ATTR_RO(die_cpus_list, CPULIST_FILE_MAX_BYTES);
#endif

define_siblings_read_func(package_cpus, core_cpumask);
static const BIN_ATTR_RO(package_cpus, CPUMAP_FILE_MAX_BYTES);
static const BIN_ATTR_RO(package_cpus_list, CPULIST_FILE_MAX_BYTES);

#ifdef TOPOLOGY_BOOK_SYSFS
define_id_show_func(book_id, "%d");
__unsafe static DEVICE_ATTR_RO(book_id);
define_siblings_read_func(book_siblings, book_cpumask);
static const BIN_ATTR_RO(book_siblings, CPUMAP_FILE_MAX_BYTES);
static const BIN_ATTR_RO(book_siblings_list, CPULIST_FILE_MAX_BYTES);
#endif

#ifdef TOPOLOGY_DRAWER_SYSFS
define_id_show_func(drawer_id, "%d");
__unsafe static DEVICE_ATTR_RO(drawer_id);
define_siblings_read_func(drawer_siblings, drawer_cpumask);
static const BIN_ATTR_RO(drawer_siblings, CPUMAP_FILE_MAX_BYTES);
static const BIN_ATTR_RO(drawer_siblings_list, CPULIST_FILE_MAX_BYTES);
#endif

#ifdef __SAFE_C__
enum {
	TOPOLOGY_BIN_CORE_CPUS,
	TOPOLOGY_BIN_CORE_CPUS_LIST,
	TOPOLOGY_BIN_THREAD_SIBLINGS,
	TOPOLOGY_BIN_THREAD_SIBLINGS_LIST,
	TOPOLOGY_BIN_CORE_SIBLINGS,
	TOPOLOGY_BIN_CORE_SIBLINGS_LIST,
#ifdef TOPOLOGY_CLUSTER_SYSFS
	TOPOLOGY_BIN_CLUSTER_CPUS,
	TOPOLOGY_BIN_CLUSTER_CPUS_LIST,
#endif
#ifdef TOPOLOGY_DIE_SYSFS
	TOPOLOGY_BIN_DIE_CPUS,
	TOPOLOGY_BIN_DIE_CPUS_LIST,
#endif
	TOPOLOGY_BIN_PACKAGE_CPUS,
	TOPOLOGY_BIN_PACKAGE_CPUS_LIST,
#ifdef TOPOLOGY_BOOK_SYSFS
	TOPOLOGY_BIN_BOOK_SIBLINGS,
	TOPOLOGY_BIN_BOOK_SIBLINGS_LIST,
#endif
#ifdef TOPOLOGY_DRAWER_SYSFS
	TOPOLOGY_BIN_DRAWER_SIBLINGS,
	TOPOLOGY_BIN_DRAWER_SIBLINGS_LIST,
#endif
	TOPOLOGY_BIN_END,
	NR_TOPOLOGY_BIN_ATTRS
};

static const struct {
	const struct bin_attribute *_Unchecked __safec_nullable attrs[NR_TOPOLOGY_BIN_ATTRS];
} bin_attrs_box = {
	.attrs = {
		[TOPOLOGY_BIN_CORE_CPUS] = &bin_attr_core_cpus,
		[TOPOLOGY_BIN_CORE_CPUS_LIST] = &bin_attr_core_cpus_list,
		[TOPOLOGY_BIN_THREAD_SIBLINGS] = &bin_attr_thread_siblings,
		[TOPOLOGY_BIN_THREAD_SIBLINGS_LIST] = &bin_attr_thread_siblings_list,
		[TOPOLOGY_BIN_CORE_SIBLINGS] = &bin_attr_core_siblings,
		[TOPOLOGY_BIN_CORE_SIBLINGS_LIST] = &bin_attr_core_siblings_list,
#ifdef TOPOLOGY_CLUSTER_SYSFS
		[TOPOLOGY_BIN_CLUSTER_CPUS] = &bin_attr_cluster_cpus,
		[TOPOLOGY_BIN_CLUSTER_CPUS_LIST] = &bin_attr_cluster_cpus_list,
#endif
#ifdef TOPOLOGY_DIE_SYSFS
		[TOPOLOGY_BIN_DIE_CPUS] = &bin_attr_die_cpus,
		[TOPOLOGY_BIN_DIE_CPUS_LIST] = &bin_attr_die_cpus_list,
#endif
		[TOPOLOGY_BIN_PACKAGE_CPUS] = &bin_attr_package_cpus,
		[TOPOLOGY_BIN_PACKAGE_CPUS_LIST] = &bin_attr_package_cpus_list,
#ifdef TOPOLOGY_BOOK_SYSFS
		[TOPOLOGY_BIN_BOOK_SIBLINGS] = &bin_attr_book_siblings,
		[TOPOLOGY_BIN_BOOK_SIBLINGS_LIST] = &bin_attr_book_siblings_list,
#endif
#ifdef TOPOLOGY_DRAWER_SYSFS
		[TOPOLOGY_BIN_DRAWER_SIBLINGS] = &bin_attr_drawer_siblings,
		[TOPOLOGY_BIN_DRAWER_SIBLINGS_LIST] = &bin_attr_drawer_siblings_list,
#endif
		[TOPOLOGY_BIN_END] = NULL,
	}
};

enum {
	TOPOLOGY_ATTR_PHYSICAL_PACKAGE_ID,
#ifdef TOPOLOGY_DIE_SYSFS
	TOPOLOGY_ATTR_DIE_ID,
#endif
#ifdef TOPOLOGY_CLUSTER_SYSFS
	TOPOLOGY_ATTR_CLUSTER_ID,
#endif
	TOPOLOGY_ATTR_CORE_ID,
#ifdef TOPOLOGY_BOOK_SYSFS
	TOPOLOGY_ATTR_BOOK_ID,
#endif
#ifdef TOPOLOGY_DRAWER_SYSFS
	TOPOLOGY_ATTR_DRAWER_ID,
#endif
	TOPOLOGY_ATTR_PPIN,
	TOPOLOGY_ATTR_END,
	NR_TOPOLOGY_DEFAULT_ATTRS
};

static const struct {
	struct attribute *_Unchecked __safec_nullable attrs[NR_TOPOLOGY_DEFAULT_ATTRS];
} default_attrs_box = {
	.attrs = {
		[TOPOLOGY_ATTR_PHYSICAL_PACKAGE_ID] = &dev_attr_physical_package_id.attr,
#ifdef TOPOLOGY_DIE_SYSFS
		[TOPOLOGY_ATTR_DIE_ID] = &dev_attr_die_id.attr,
#endif
#ifdef TOPOLOGY_CLUSTER_SYSFS
		[TOPOLOGY_ATTR_CLUSTER_ID] = &dev_attr_cluster_id.attr,
#endif
		[TOPOLOGY_ATTR_CORE_ID] = &dev_attr_core_id.attr,
#ifdef TOPOLOGY_BOOK_SYSFS
		[TOPOLOGY_ATTR_BOOK_ID] = &dev_attr_book_id.attr,
#endif
#ifdef TOPOLOGY_DRAWER_SYSFS
		[TOPOLOGY_ATTR_DRAWER_ID] = &dev_attr_drawer_id.attr,
#endif
		[TOPOLOGY_ATTR_PPIN] = &dev_attr_ppin.attr,
		[TOPOLOGY_ATTR_END] = NULL,
	}
};
#else
static const struct bin_attribute *const bin_attrs[] = {
	&bin_attr_core_cpus,
	&bin_attr_core_cpus_list,
	&bin_attr_thread_siblings,
	&bin_attr_thread_siblings_list,
	&bin_attr_core_siblings,
	&bin_attr_core_siblings_list,
#ifdef TOPOLOGY_CLUSTER_SYSFS
	&bin_attr_cluster_cpus,
	&bin_attr_cluster_cpus_list,
#endif
#ifdef TOPOLOGY_DIE_SYSFS
	&bin_attr_die_cpus,
	&bin_attr_die_cpus_list,
#endif
	&bin_attr_package_cpus,
	&bin_attr_package_cpus_list,
#ifdef TOPOLOGY_BOOK_SYSFS
	&bin_attr_book_siblings,
	&bin_attr_book_siblings_list,
#endif
#ifdef TOPOLOGY_DRAWER_SYSFS
	&bin_attr_drawer_siblings,
	&bin_attr_drawer_siblings_list,
#endif
	NULL
};

static struct attribute *default_attrs[] = {
	&dev_attr_physical_package_id.attr,
#ifdef TOPOLOGY_DIE_SYSFS
	&dev_attr_die_id.attr,
#endif
#ifdef TOPOLOGY_CLUSTER_SYSFS
	&dev_attr_cluster_id.attr,
#endif
	&dev_attr_core_id.attr,
#ifdef TOPOLOGY_BOOK_SYSFS
	&dev_attr_book_id.attr,
#endif
#ifdef TOPOLOGY_DRAWER_SYSFS
	&dev_attr_drawer_id.attr,
#endif
	&dev_attr_ppin.attr,
	NULL
};
#endif

__unsafe static __always_inline bool
topology_ppin_visible(struct kobject *kobj)
{
	return !!topology_ppin(kobj_to_dev(kobj)->id);
}

static umode_t topology_is_visible(struct kobject *kobj,
				   struct attribute *attr, int unused)
{
	if (attr == &dev_attr_ppin.attr && !topology_ppin_visible(kobj))
		return 0;

	return attr->mode;
}

#ifdef __SAFE_C__
__unsafe static struct attribute_group topology_attr_group __ro_after_init = {
	.is_visible = topology_is_visible,
	.name = "topology"
};

__unsafe static inline void topology_bind_attrs(void)
{
	topology_attr_group.attrs = (struct attribute **)default_attrs_box.attrs;
	topology_attr_group.bin_attrs =
		(const struct bin_attribute *const *)bin_attrs_box.attrs;
}
#else
static const struct attribute_group topology_attr_group = {
	.attrs = default_attrs,
	.bin_attrs = bin_attrs,
	.is_visible = topology_is_visible,
	.name = "topology"
};
#define topology_bind_attrs() do {} while (0)
#endif

__unsafe static __always_inline int
topology_sysfs_create_cpu_group(unsigned int cpu, const struct attribute_group *grp)
{
	struct device *dev = get_cpu_device(cpu);

	if (!dev)
		return -ENODEV;
	return sysfs_create_group(&dev->kobj, grp);
}

__unsafe static __always_inline void
topology_sysfs_remove_cpu_group(unsigned int cpu, const struct attribute_group *grp)
{
	struct device *dev = get_cpu_device(cpu);

	if (dev)
		sysfs_remove_group(&dev->kobj, grp);
}

/* Add/Remove cpu_topology interface for CPU device */
static int topology_add_dev(unsigned int cpu)
{
	return topology_sysfs_create_cpu_group(cpu, &topology_attr_group);
}

static int topology_remove_dev(unsigned int cpu)
{
	topology_sysfs_remove_cpu_group(cpu, &topology_attr_group);
	return 0;
}

static int __init topology_sysfs_init(void)
{
	topology_bind_attrs();
	return cpuhp_setup_state(CPUHP_TOPOLOGY_PREPARE,
				 "base/topology:prepare", topology_add_dev,
				 topology_remove_dev);
}

device_initcall(topology_sysfs_init);

DEFINE_PER_CPU(unsigned long, cpu_scale) = SCHED_CAPACITY_SCALE;
EXPORT_PER_CPU_SYMBOL_GPL(cpu_scale);

__unsafe static __always_inline void
topology_write_cpu_scale(unsigned int cpu, unsigned long capacity)
{
	per_cpu(cpu_scale, cpu) = capacity;
}

void topology_set_cpu_scale(unsigned int cpu, unsigned long capacity)
{
	topology_write_cpu_scale(cpu, capacity);
}

__unsafe static __always_inline struct cpu *
topology_dev_to_cpu(struct device *dev)
{
	return container_of(dev, struct cpu, dev);
}

__unsafe static __always_inline ssize_t
topology_emit_cpu_capacity(char *buf, int cpu)
{
	return sysfs_emit(buf, "%lu\n", topology_get_cpu_scale(cpu));
}

static ssize_t cpu_capacity_show(struct device *dev,
				 struct device_attribute *attr,
				 char *buf)
{
	struct cpu *cpu = topology_dev_to_cpu(dev);

	return topology_emit_cpu_capacity(buf, cpu->dev.id);
}

__unsafe static DEVICE_ATTR_RO(cpu_capacity);

__unsafe static __always_inline int
topology_cpu_device_create_file(unsigned int cpu, const struct device_attribute *attr)
{
	struct device *cpu_dev = get_cpu_device(cpu);

	if (!cpu_dev)
		return -ENOENT;

	device_create_file(cpu_dev, attr);
	return 0;
}

__unsafe static __always_inline int
topology_cpu_device_remove_file(unsigned int cpu, const struct device_attribute *attr)
{
	struct device *cpu_dev = get_cpu_device(cpu);

	if (!cpu_dev)
		return -ENOENT;

	device_remove_file(cpu_dev, attr);
	return 0;
}

static int cpu_capacity_sysctl_add(unsigned int cpu)
{
	return topology_cpu_device_create_file(cpu, &dev_attr_cpu_capacity);
}

static int cpu_capacity_sysctl_remove(unsigned int cpu)
{
	return topology_cpu_device_remove_file(cpu, &dev_attr_cpu_capacity);
}

static int register_cpu_capacity_sysctl(void)
{
	cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "topology/cpu-capacity",
			  cpu_capacity_sysctl_add, cpu_capacity_sysctl_remove);

	return 0;
}
subsys_initcall(register_cpu_capacity_sysctl);

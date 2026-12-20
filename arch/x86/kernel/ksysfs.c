// SPDX-License-Identifier: GPL-2.0-only
/*
 * Architecture specific sysfs attributes in /sys/kernel
 *
 * Copyright (C) 2007, Intel Corp.
 *      Huang Ying <ying.huang@intel.com>
 * Copyright (C) 2013, 2013 Red Hat, Inc.
 *      Dave Young <dyoung@redhat.com>
 */

#include <linux/kobject.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/init.h>
#include <linux/stat.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/io.h>

#include <asm/setup.h>

static ssize_t version_show(struct kobject *kobj,
			    struct kobj_attribute *attr, char *buf)
{
	return sprintf(buf, "0x%04x\n", boot_params.hdr.version);
}

__unsafe static struct kobj_attribute boot_params_version_attr = __ATTR_RO(version);

static ssize_t boot_params_data_read(struct file *fp, struct kobject *kobj,
				     const struct bin_attribute *bin_attr,
				     char *buf, loff_t off, size_t count)
{
#ifdef __SAFE_C__
	__unsafe {
		memcpy(__unsafe_forge_bidi_indexable(char *, buf, count),
		       __unsafe_forge_bidi_indexable(const void *,
						     (const u8 *)&boot_params + off,
						     count),
		       count);
	}
#else
	memcpy(buf, (void *)&boot_params + off, count);
#endif
	return count;
}

static const struct bin_attribute boot_params_data_attr = {
	.attr = {
		.name = "data",
		.mode = S_IRUGO,
	},
	.read = boot_params_data_read,
	.size = sizeof(boot_params),
};

#ifdef __SAFE_C__
static const struct {
	struct attribute *_Unchecked attrs[2];
} boot_params_version_attrs_box = {
	{
		&boot_params_version_attr.attr,
		NULL,
	}
};

static const struct {
	const struct bin_attribute *_Unchecked attrs[2];
} boot_params_data_attrs_box = {
	{
		&boot_params_data_attr,
		NULL,
	}
};

__unsafe static struct attribute_group boot_params_attr_group __ro_after_init;

__unsafe static inline void boot_params_bind_attrs(void)
{
	boot_params_attr_group.attrs =
		(struct attribute **)boot_params_version_attrs_box.attrs;
	boot_params_attr_group.bin_attrs =
		(const struct bin_attribute *const *)boot_params_data_attrs_box.attrs;
}
#else
static struct attribute *boot_params_version_attrs[] = {
	&boot_params_version_attr.attr,
	NULL,
};

static const struct bin_attribute *const boot_params_data_attrs[] = {
	&boot_params_data_attr,
	NULL,
};

static const struct attribute_group boot_params_attr_group = {
	.attrs = boot_params_version_attrs,
	.bin_attrs = boot_params_data_attrs,
};
#define boot_params_bind_attrs() do {} while (0)
#endif

static int kobj_to_setup_data_nr(struct kobject *kobj, int *nr)
{
	const char *__safec_null_terminated __safec_nullable name = kobject_name(kobj);

	if (!name)
		return -EINVAL;

	return kstrtoint(name, 10, nr);
}

static inline struct setup_data *__safec_nullable
setup_data_remap(u64 paddr, size_t size)
{
#ifdef __SAFE_C__
	void *__single __safec_nullable raw = memremap(paddr, size, MEMREMAP_WB);

	if (!raw)
		return NULL;
	__unsafe {
		return __unsafe_forge_single(struct setup_data *, raw);
	}
#else
	return memremap(paddr, size, MEMREMAP_WB);
#endif
}

static inline void read_setup_indirect(const struct setup_data *data,
					 struct setup_indirect *ind)
{
#ifdef __SAFE_C__
	__unsafe {
		const u8 *__unsafe_indexable raw = (const u8 *)data;

		memcpy(ind,
		       __unsafe_forge_bidi_indexable(const void *,
						     raw + offsetof(struct setup_data, data),
						     sizeof(*ind)),
		       sizeof(*ind));
	}
#else
	memcpy(ind, data->data, sizeof(*ind));
#endif
}

static int get_setup_data_paddr(int nr, u64 *paddr)
{
	int i = 0;
	struct setup_data *__safec_nullable data;
	u64 pa_data = boot_params.hdr.setup_data;

	while (pa_data) {
		if (nr == i) {
			*paddr = pa_data;
			return 0;
		}
		data = setup_data_remap(pa_data, sizeof(*data));
		if (!data)
			return -ENOMEM;

		pa_data = data->next;
		memunmap(data);
		i++;
	}
	return -EINVAL;
}

static int __init get_setup_data_size(int nr, size_t *size)
{
	u64 pa_data = boot_params.hdr.setup_data, pa_next;
	struct setup_data *__safec_nullable data;
	int i = 0;
	u32 len;

	while (pa_data) {
		data = setup_data_remap(pa_data, sizeof(*data));
		if (!data)
			return -ENOMEM;
		pa_next = data->next;

		if (nr == i) {
			if (data->type == SETUP_INDIRECT) {
				struct setup_indirect indirect;

				len = sizeof(*data) + data->len;
				memunmap(data);
				data = setup_data_remap(pa_data, len);
				if (!data)
					return -ENOMEM;

				read_setup_indirect(data, &indirect);
				if (indirect.type != SETUP_INDIRECT)
					*size = indirect.len;
				else
					*size = data->len;
			} else {
				*size = data->len;
			}

			memunmap(data);
			return 0;
		}

		pa_data = pa_next;
		memunmap(data);
		i++;
	}
	return -EINVAL;
}

static ssize_t type_show(struct kobject *kobj,
			 struct kobj_attribute *attr, char *buf)
{
	struct setup_data *__safec_nullable data;
	int nr, ret;
	u64 paddr;
	u32 len;

	ret = kobj_to_setup_data_nr(kobj, &nr);
	if (ret)
		return ret;

	ret = get_setup_data_paddr(nr, &paddr);
	if (ret)
		return ret;
	data = setup_data_remap(paddr, sizeof(*data));
	if (!data)
		return -ENOMEM;

	if (data->type == SETUP_INDIRECT) {
		struct setup_indirect indirect;

		len = sizeof(*data) + data->len;
		memunmap(data);
		data = setup_data_remap(paddr, len);
		if (!data)
			return -ENOMEM;

		read_setup_indirect(data, &indirect);
		ret = sprintf(buf, "0x%x\n", indirect.type);
	} else {
		ret = sprintf(buf, "0x%x\n", data->type);
	}

	memunmap(data);
	return ret;
}

static ssize_t setup_data_data_read(struct file *fp,
				    struct kobject *kobj,
				    const struct bin_attribute *bin_attr,
				    char *buf,
				    loff_t off, size_t count)
{
	struct setup_data *__safec_nullable data;
	void *__bidi_indexable __safec_nullable p;
	int nr, ret = 0;
	u64 paddr, len;

	ret = kobj_to_setup_data_nr(kobj, &nr);
	if (ret)
		return ret;

	ret = get_setup_data_paddr(nr, &paddr);
	if (ret)
		return ret;
	data = setup_data_remap(paddr, sizeof(*data));
	if (!data)
		return -ENOMEM;

	if (data->type == SETUP_INDIRECT) {
		struct setup_indirect indirect;

		len = sizeof(*data) + data->len;
		memunmap(data);
		data = setup_data_remap(paddr, len);
		if (!data)
			return -ENOMEM;

		read_setup_indirect(data, &indirect);
		if (indirect.type != SETUP_INDIRECT) {
			paddr = indirect.addr;
			len = indirect.len;
		} else {
			paddr += sizeof(*data);
			len = data->len;
		}
	} else {
		paddr += sizeof(*data);
		len = data->len;
	}

	if (off > len) {
		ret = -EINVAL;
		goto out;
	}

	if (count > len - off)
		count = len - off;

	if (!count)
		goto out;

	ret = count;
#ifdef __SAFE_C__
	__unsafe {
		void *__single mapped = memremap(paddr, len, MEMREMAP_WB);

		p = mapped ? __unsafe_forge_bidi_indexable(void *, mapped, len) : NULL;
	}
#else
	p = memremap(paddr, len, MEMREMAP_WB);
#endif
	if (!p) {
		ret = -ENOMEM;
		goto out;
	}
#ifdef __SAFE_C__
	{
		void *__bidi_indexable dst;

		__unsafe { dst = __unsafe_forge_bidi_indexable(void *, buf, count); }
		memcpy(dst, p + off, count);
	}
#else
	memcpy(buf, p + off, count);
#endif
	memunmap(p);
out:
	memunmap(data);
	return ret;
}

__unsafe static struct kobj_attribute type_attr = __ATTR_RO(type);

__unsafe static struct bin_attribute data_attr __ro_after_init = {
	.attr = {
		.name = "data",
		.mode = S_IRUGO,
	},
	.read = setup_data_data_read,
};

#ifdef __SAFE_C__
static const struct {
	struct attribute *_Unchecked attrs[2];
} setup_data_type_attrs_box = {
	{
		&type_attr.attr,
		NULL,
	}
};

static const struct {
	const struct bin_attribute *_Unchecked attrs[2];
} setup_data_data_attrs_box = {
	{
		&data_attr,
		NULL,
	}
};

__unsafe static struct attribute_group setup_data_attr_group __ro_after_init;

__unsafe static inline void setup_data_bind_attrs(void)
{
	setup_data_attr_group.attrs =
		(struct attribute **)setup_data_type_attrs_box.attrs;
	setup_data_attr_group.bin_attrs =
		(const struct bin_attribute *const *)setup_data_data_attrs_box.attrs;
}

struct setup_data_kobj_slot {
	struct kobject *_Unchecked __safec_nullable kobj;
};

__unsafe static inline void
setup_data_slot_set(struct setup_data_kobj_slot *slot, struct kobject *kobj)
{
	slot->kobj = kobj;
}

__unsafe static inline struct kobject *
setup_data_slot_get(const struct setup_data_kobj_slot *slot)
{
	return __unsafe_forge_single(struct kobject *, slot->kobj);
}

__unsafe static inline struct setup_data_kobj_slot *__safec_counted_by(nr) __safec_nullable
setup_data_alloc_slots(int nr)
{
	struct setup_data_kobj_slot *slots = kmalloc_objs(struct setup_data_kobj_slot, nr);

	if (!slots)
		return NULL;
	return __unsafe_forge_bidi_indexable(struct setup_data_kobj_slot *,
					     slots,
					     (size_t)nr * sizeof(struct setup_data_kobj_slot));
}

__unsafe static inline void
setup_data_free_slots(struct setup_data_kobj_slot *__safec_counted_by(nr) slots, int nr)
{
	kfree(slots);
}
#else
static struct attribute *setup_data_type_attrs[] = {
	&type_attr.attr,
	NULL,
};

static const struct bin_attribute *const setup_data_data_attrs[] = {
	&data_attr,
	NULL,
};

static const struct attribute_group setup_data_attr_group = {
	.attrs = setup_data_type_attrs,
	.bin_attrs = setup_data_data_attrs,
};
#define setup_data_bind_attrs() do {} while (0)
struct setup_data_kobj_slot {
	struct kobject *kobj;
};
#define setup_data_slot_set(slot, k) ((slot)->kobj = (k))
#define setup_data_slot_get(slot) ((slot)->kobj)
#define setup_data_alloc_slots(nr) kmalloc_objs(struct setup_data_kobj_slot, nr)
#define setup_data_free_slots(slots, nr) kfree(slots)
#endif

static int __init create_setup_data_node(struct kobject *parent,
					 struct setup_data_kobj_slot *slot, int nr)
{
	int ret = 0;
	size_t size;
	struct kobject *__safec_nullable kobj;
	char name[16]; /* should be enough for setup_data nodes numbers */
	snprintf(name, 16, "%d", nr);

#ifdef __SAFE_C__
	__unsafe {
		kobj = kobject_create_and_add(__unsafe_null_terminated_from_indexable(name),
					      parent);
	}
#else
	kobj = kobject_create_and_add(name, parent);
#endif
	if (!kobj)
		return -ENOMEM;

	ret = get_setup_data_size(nr, &size);
	if (ret)
		goto out_kobj;

	data_attr.size = size;
	ret = sysfs_create_group(kobj, &setup_data_attr_group);
	if (ret)
		goto out_kobj;
	setup_data_slot_set(slot, kobj);

	return 0;
out_kobj:
	kobject_put(kobj);
	return ret;
}

static void __init cleanup_setup_data_node(struct kobject *kobj)
{
	sysfs_remove_group(kobj, &setup_data_attr_group);
	kobject_put(kobj);
}

static int __init get_setup_data_total_num(u64 pa_data, int *nr)
{
	int ret = 0;
	struct setup_data *__safec_nullable data;

	*nr = 0;
	while (pa_data) {
		*nr += 1;
		data = setup_data_remap(pa_data, sizeof(*data));
		if (!data) {
			ret = -ENOMEM;
			goto out;
		}
		pa_data = data->next;
		memunmap(data);
	}

out:
	return ret;
}

static int __init create_setup_data_nodes(struct kobject *parent)
{
	struct kobject *setup_data_kobj;
	u64 pa_data;
	int i, j, count = 0, nr = 0, ret = 0;
	struct setup_data_kobj_slot *__safec_counted_by(nr) __safec_nullable kobjp = NULL;

	pa_data = boot_params.hdr.setup_data;
	if (!pa_data)
		return 0;

	setup_data_kobj = kobject_create_and_add("setup_data", parent);
	if (!setup_data_kobj) {
		ret = -ENOMEM;
		goto out;
	}

	ret = get_setup_data_total_num(pa_data, &count);
	if (ret)
		goto out_setup_data_kobj;

	setup_data_bind_attrs();

	__safec_set(kobjp, nr, setup_data_alloc_slots(count), count);
	if (!kobjp) {
		ret = -ENOMEM;
		goto out_setup_data_kobj;
	}

	for (i = 0; i < nr; i++) {
		ret = create_setup_data_node(setup_data_kobj, &kobjp[i], i);
		if (ret)
			goto out_clean_nodes;
	}

	setup_data_free_slots(kobjp, nr);
	return 0;

out_clean_nodes:
	for (j = i - 1; j >= 0; j--)
		cleanup_setup_data_node(setup_data_slot_get(&kobjp[j]));
	setup_data_free_slots(kobjp, nr);
out_setup_data_kobj:
	kobject_put(setup_data_kobj);
out:
	return ret;
}

__unsafe static inline struct kobject *__safec_nullable
boot_params_create_root_kobj(const char *name)
{
	return kobject_create_and_add(name, kernel_kobj);
}

static int __init boot_params_ksysfs_init(void)
{
	int ret;
	struct kobject *boot_params_kobj;

	boot_params_bind_attrs();

	boot_params_kobj = boot_params_create_root_kobj("boot_params");
	if (!boot_params_kobj) {
		ret = -ENOMEM;
		goto out;
	}

	ret = sysfs_create_group(boot_params_kobj, &boot_params_attr_group);
	if (ret)
		goto out_boot_params_kobj;

	ret = create_setup_data_nodes(boot_params_kobj);
	if (ret)
		goto out_create_group;

	return 0;
out_create_group:
	sysfs_remove_group(boot_params_kobj, &boot_params_attr_group);
out_boot_params_kobj:
	kobject_put(boot_params_kobj);
out:
	return ret;
}

arch_initcall(boot_params_ksysfs_init);

// SPDX-License-Identifier: GPL-2.0
/*
 *  linux/fs/char_dev.c
 *
 *  Copyright (C) 1991, 1992  Linus Torvalds
 */

#include <linux/init.h>
#include <linux/fs.h>
#include <linux/kdev_t.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/cleanup.h>

#include <linux/major.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <linux/seq_file.h>

#include <linux/kobject.h>
#include <linux/kobj_map.h>
#include <linux/cdev.h>
#include <linux/mutex.h>
#include <linux/backing-dev.h>
#include <linux/tty.h>

#include "internal.h"

#ifdef __SAFE_C__
struct char_dev_map_box {
	struct kobj_map *_Unchecked __safec_nullable ptr;
};
__unsafe static struct char_dev_map_box __safec_cdev_map __ro_after_init;
#define cdev_map (__safec_cdev_map.ptr)

__unsafe static __always_inline struct char_device_struct *_Unchecked
__safec_err_chrdev(long err)
{
	return ERR_PTR(err);
}
#else
static struct kobj_map *cdev_map __ro_after_init;
#define __safec_err_chrdev(err) ERR_PTR(err)
#endif

#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static struct mutex chrdevs_lock = {
	.owner = ATOMIC_LONG_INIT(0),
	.wait_lock = __RAW_SPIN_LOCK_INITIALIZER(chrdevs_lock.wait_lock),
	.first_waiter = NULL,
	__DEBUG_MUTEX_INITIALIZER(chrdevs_lock)
	__DEP_MAP_MUTEX_INITIALIZER(chrdevs_lock)
};
#else
__unsafe static DEFINE_MUTEX(chrdevs_lock);
#endif

#define CHRDEV_MAJOR_HASH_SIZE 255

struct char_device_struct {
	struct char_device_struct *_Unchecked __safec_nullable next;
	unsigned int major;
	unsigned int baseminor;
	int minorct;
	char name[64];
	struct cdev *_Unchecked __safec_nullable cdev;		/* will die */
};

#ifdef __SAFE_C__
struct chrdev_slot {
	struct char_device_struct *_Unchecked __safec_nullable head;
};
__unsafe static struct chrdev_slot chrdevs[CHRDEV_MAJOR_HASH_SIZE];

static __always_inline struct char_device_struct *_Unchecked __safec_nullable
__safec_chrdev_head(int idx)
{
	__unsafe {
		return chrdevs[idx].head;
	}
}

static __always_inline struct char_device_struct *_Unchecked __safec_nullable
__safec_chrdev_next(const struct char_device_struct *_Unchecked cd)
{
	__unsafe {
		return cd->next;
	}
}

__unsafe static __always_inline struct char_device_struct *_Owned __safec_nullable
__safec_alloc_chrdev(void)
{
	return kzalloc_obj(struct char_device_struct);
}

__unsafe static __always_inline void
__safec_free_chrdev(struct char_device_struct *_Owned __safec_nullable cd)
{
	kfree(cd);
}

__unsafe static __always_inline struct char_device_struct *_Unchecked
__safec_chrdev_insert(int idx,
		      struct char_device_struct *_Unchecked __safec_nullable prev,
		      struct char_device_struct *_Unchecked __safec_nullable curr,
		      struct char_device_struct *_Owned cd)
{
	if (!prev) {
		cd->next = curr;
		chrdevs[idx].head = cd;
	} else {
		cd->next = prev->next;
		prev->next = cd;
	}
	return cd;
}

__unsafe static __always_inline struct char_device_struct *_Owned __safec_nullable
__safec_chrdev_unlink(int idx, unsigned major, unsigned baseminor, int minorct)
{
	struct char_device_struct *cd = NULL;
	struct char_device_struct **cp;

	for (cp = &chrdevs[idx].head; *cp; ) {
		struct char_device_struct *curr = *cp;

		if (curr->major == major &&
		    curr->baseminor == baseminor &&
		    curr->minorct == minorct)
			break;
		cp = &curr->next;
	}
	if (*cp) {
		cd = *cp;
		*cp = cd->next;
	}
	return cd;
}
__unsafe static __always_inline bool
__safec_chrdev_is_err(const struct char_device_struct *_Unchecked cd)
{
	return IS_ERR(cd);
}

__unsafe static __always_inline long
__safec_chrdev_err(const struct char_device_struct *_Unchecked cd)
{
	return PTR_ERR(cd);
}

__unsafe static __always_inline struct cdev *_Owned __safec_nullable
__safec_cdev_alloc(void)
{
	return cdev_alloc();
}

__unsafe static __always_inline void
__safec_cdev_put_owned(struct cdev *_Owned cdev)
{
	kobject_put(&cdev->kobj);
}

__unsafe static __always_inline int
__safec_cdev_set_name(struct cdev *cdev, const char *name)
{
	return kobject_set_name(&cdev->kobj, "%s", name);
}

__unsafe static __always_inline void
__safec_cdev_set_ops(struct cdev *cdev, const struct file_operations *fops)
{
	cdev->owner = fops->owner;
	cdev->ops = fops;
}

__unsafe static __always_inline void
__safec_chrdev_set_cdev(struct char_device_struct *_Unchecked cd,
			struct cdev *_Owned cdev)
{
	cd->cdev = cdev;
}

static __always_inline struct cdev *__safec_nullable
__safec_chrdev_get_cdev(const struct char_device_struct *cd)
{
	__unsafe {
		return cd->cdev;
	}
}

static __always_inline unsigned int
__safec_chrdev_major(const struct char_device_struct *_Unchecked cd)
{
	__unsafe {
		return cd->major;
	}
}

static __always_inline unsigned int
__safec_chrdev_baseminor(const struct char_device_struct *_Unchecked cd)
{
	__unsafe {
		return cd->baseminor;
	}
}
__unsafe static __always_inline void
__safec_chrdev_show_seq(struct seq_file *f,
			const struct char_device_struct *_Unchecked cd)
{
	seq_printf(f, "%3d %s\n", cd->major,
		   __unsafe_null_terminated_from_indexable(cd->name));
}
#else
static struct char_device_struct *chrdevs[CHRDEV_MAJOR_HASH_SIZE];
#endif

/* index in the above */
static inline int major_to_index(unsigned major)
{
	return major % CHRDEV_MAJOR_HASH_SIZE;
}

#ifdef CONFIG_PROC_FS

void chrdev_show(struct seq_file *f, off_t offset)
{
#ifdef __SAFE_C__
	struct char_device_struct *_Unchecked __safec_nullable cd;

	mutex_lock(&chrdevs_lock);
	for (cd = __safec_chrdev_head(major_to_index(offset)); cd; cd = __safec_chrdev_next(cd)) {
		if (__safec_chrdev_major(cd) == offset)
			__safec_chrdev_show_seq(f, cd);
	}
#else
	struct char_device_struct *__safec_nullable cd;

	mutex_lock(&chrdevs_lock);
	for (cd = chrdevs[major_to_index(offset)]; cd; cd = cd->next) {
		if (cd->major == offset) {
			seq_printf(f, "%3d %s\n", cd->major, cd->name);
		}
	}
#endif
	mutex_unlock(&chrdevs_lock);
}

#endif /* CONFIG_PROC_FS */

static int find_dynamic_major(void)
{
	int i;
#ifdef __SAFE_C__
	struct char_device_struct *_Unchecked __safec_nullable cd;
#else
	struct char_device_struct *__safec_nullable cd;
#endif

	for (i = ARRAY_SIZE(chrdevs)-1; i >= CHRDEV_MAJOR_DYN_END; i--) {
#ifdef __SAFE_C__
		if (__safec_chrdev_head(i) == NULL)
#else
		if (chrdevs[i] == NULL)
#endif
			return i;
	}

	for (i = CHRDEV_MAJOR_DYN_EXT_START;
	     i >= CHRDEV_MAJOR_DYN_EXT_END; i--) {
#ifdef __SAFE_C__
		for (cd = __safec_chrdev_head(major_to_index(i)); cd; cd = __safec_chrdev_next(cd))
			if (__safec_chrdev_major(cd) == i)
				break;
#else
		for (cd = chrdevs[major_to_index(i)]; cd; cd = cd->next)
			if (cd->major == i)
				break;
#endif

		if (cd == NULL)
			return i;
	}

	return -EBUSY;
}

/*
 * Register a single major with a specified minor range.
 *
 * If major == 0 this function will dynamically allocate an unused major.
 * If major > 0 this function will attempt to reserve the range of minors
 * with given major.
 *
 */
#ifdef __SAFE_C__
static struct char_device_struct *_Unchecked
__register_chrdev_region(unsigned int major, unsigned int baseminor,
			   int minorct, const char *name)
{
	struct char_device_struct *_Owned __safec_nullable cd = NULL;
	struct char_device_struct *_Unchecked __safec_nullable curr;
	struct char_device_struct *_Unchecked __safec_nullable prev = NULL;
	int ret;
	int i;

	if (major >= CHRDEV_MAJOR_MAX) {
		pr_err("CHRDEV \"%s\" major requested (%u) is greater than the maximum (%u)\n",
		       name, major, CHRDEV_MAJOR_MAX-1);
		return __safec_err_chrdev(-EINVAL);
	}

	if (minorct > MINORMASK + 1 - baseminor) {
		pr_err("CHRDEV \"%s\" minor range requested (%u-%u) is out of range of maximum range (%u-%u) for a single major\n",
			name, baseminor, baseminor + minorct - 1, 0, MINORMASK);
		return __safec_err_chrdev(-EINVAL);
	}

	cd = __safec_alloc_chrdev();
	if (cd == NULL)
		return __safec_err_chrdev(-ENOMEM);

	mutex_lock(&chrdevs_lock);

	if (major == 0) {
		ret = find_dynamic_major();
		if (ret < 0) {
			pr_err("CHRDEV \"%s\" dynamic allocation region is full\n",
			       name);
			mutex_unlock(&chrdevs_lock);
			__safec_free_chrdev(cd);
			return __safec_err_chrdev(ret);
		}
		major = ret;
	}

	ret = -EBUSY;
	i = major_to_index(major);
	for (curr = __safec_chrdev_head(i); curr; prev = curr, curr = __safec_chrdev_next(curr)) {
		unsigned int curr_major;
		unsigned int curr_base;
		int curr_minorct;

		__unsafe {
			curr_major = curr->major;
			curr_base = curr->baseminor;
			curr_minorct = curr->minorct;
		}
		if (curr_major < major)
			continue;

		if (curr_major > major)
			break;

		if (curr_base + curr_minorct <= baseminor)
			continue;

		if (curr_base >= baseminor + minorct)
			break;

		mutex_unlock(&chrdevs_lock);
		__safec_free_chrdev(cd);
		return __safec_err_chrdev(ret);
	}

	cd->major = major;
	cd->baseminor = baseminor;
	cd->minorct = minorct;
	strscpy(cd->name, name, sizeof(cd->name));

	{
		struct char_device_struct *_Unchecked inserted =
			__safec_chrdev_insert(i, prev, curr, cd);

		mutex_unlock(&chrdevs_lock);
		return inserted;
	}
}
#else
static struct char_device_struct *
__register_chrdev_region(unsigned int major, unsigned int baseminor,
			   int minorct, const char *name)
{
	struct char_device_struct *__safec_nullable cd __free(kfree) = NULL;
	struct char_device_struct *__safec_nullable curr;
	struct char_device_struct *__safec_nullable prev = NULL;
	int ret;
	int i;

	if (major >= CHRDEV_MAJOR_MAX) {
		pr_err("CHRDEV \"%s\" major requested (%u) is greater than the maximum (%u)\n",
		       name, major, CHRDEV_MAJOR_MAX-1);
		return __safec_err_chrdev(-EINVAL);
	}

	if (minorct > MINORMASK + 1 - baseminor) {
		pr_err("CHRDEV \"%s\" minor range requested (%u-%u) is out of range of maximum range (%u-%u) for a single major\n",
			name, baseminor, baseminor + minorct - 1, 0, MINORMASK);
		return __safec_err_chrdev(-EINVAL);
	}

	cd = kzalloc_obj(struct char_device_struct);
	if (cd == NULL)
		return __safec_err_chrdev(-ENOMEM);

	guard(mutex)(&chrdevs_lock);

	if (major == 0) {
		ret = find_dynamic_major();
		if (ret < 0) {
			pr_err("CHRDEV \"%s\" dynamic allocation region is full\n",
			       name);
			return __safec_err_chrdev(ret);
		}
		major = ret;
	}

	ret = -EBUSY;
	i = major_to_index(major);
	for (curr = chrdevs[i]; curr; prev = curr, curr = curr->next) {
		if (curr->major < major)
			continue;

		if (curr->major > major)
			break;

		if (curr->baseminor + curr->minorct <= baseminor)
			continue;

		if (curr->baseminor >= baseminor + minorct)
			break;

		return __safec_err_chrdev(ret);
	}

	cd->major = major;
	cd->baseminor = baseminor;
	cd->minorct = minorct;
	strscpy(cd->name, name, sizeof(cd->name));

	if (!prev) {
		cd->next = curr;
		chrdevs[i] = cd;
	} else {
		cd->next = prev->next;
		prev->next = cd;
	}

	return_ptr(cd);
}
#endif

#ifdef __SAFE_C__
static struct char_device_struct *_Owned __safec_nullable
__unregister_chrdev_region(unsigned major, unsigned baseminor, int minorct)
{
	struct char_device_struct *_Owned __safec_nullable cd = NULL;
	int i = major_to_index(major);

	mutex_lock(&chrdevs_lock);
	cd = __safec_chrdev_unlink(i, major, baseminor, minorct);
	mutex_unlock(&chrdevs_lock);
	return cd;
}
#else
static struct char_device_struct *
__unregister_chrdev_region(unsigned major, unsigned baseminor, int minorct)
{
	struct char_device_struct *cd = NULL, **cp;
	int i = major_to_index(major);

	mutex_lock(&chrdevs_lock);
	for (cp = &chrdevs[i]; *cp; ) {
		struct char_device_struct *curr = *cp;

		if (curr->major == major &&
		    curr->baseminor == baseminor &&
		    curr->minorct == minorct)
			break;
		cp = &curr->next;
	}
	if (*cp) {
		cd = *cp;
		*cp = cd->next;
	}
	mutex_unlock(&chrdevs_lock);
	return cd;
}
#endif

/**
 * register_chrdev_region() - register a range of device numbers
 * @from: the first in the desired range of device numbers; must include
 *        the major number.
 * @count: the number of consecutive device numbers required
 * @name: the name of the device or driver.
 *
 * Return value is zero on success, a negative error code on failure.
 */
int register_chrdev_region(dev_t from, unsigned count, const char *name)
{
#ifdef __SAFE_C__
	struct char_device_struct *_Unchecked cd;
#else
	struct char_device_struct *cd;
#endif
	dev_t to = from + count;
	dev_t n, next;

	for (n = from; n < to; n = next) {
		next = MKDEV(MAJOR(n)+1, 0);
		if (next > to)
			next = to;
		cd = __register_chrdev_region(MAJOR(n), MINOR(n),
			       next - n, name);
#ifdef __SAFE_C__
		if (__safec_chrdev_is_err(cd))
			goto fail;
#else
		if (IS_ERR(cd))
			goto fail;
#endif
	}
	return 0;
fail:
	to = n;
	for (n = from; n < to; n = next) {
#ifdef __SAFE_C__
		struct char_device_struct *_Owned __safec_nullable old;

		next = MKDEV(MAJOR(n)+1, 0);
		old = __unregister_chrdev_region(MAJOR(n), MINOR(n), next - n);
		if (old)
			__safec_free_chrdev(old);
#else
		struct char_device_struct *__safec_nullable old;

		next = MKDEV(MAJOR(n)+1, 0);
		old = __unregister_chrdev_region(MAJOR(n), MINOR(n), next - n);
		if (old)
			kfree(old);
#endif
	}
#ifdef __SAFE_C__
	return __safec_chrdev_err(cd);
#else
	return PTR_ERR(cd);
#endif
}

/**
 * alloc_chrdev_region() - register a range of char device numbers
 * @dev: output parameter for first assigned number
 * @baseminor: first of the requested range of minor numbers
 * @count: the number of minor numbers required
 * @name: the name of the associated device or driver
 *
 * Allocates a range of char device numbers.  The major number will be
 * chosen dynamically, and returned (along with the first minor number)
 * in @dev.  Returns zero or a negative error code.
 */
int alloc_chrdev_region(dev_t *dev, unsigned baseminor, unsigned count,
			const char *name)
{
#ifdef __SAFE_C__
	struct char_device_struct *_Unchecked cd;
	cd = __register_chrdev_region(0, baseminor, count, name);
	if (__safec_chrdev_is_err(cd))
		return __safec_chrdev_err(cd);
	*dev = MKDEV(__safec_chrdev_major(cd), __safec_chrdev_baseminor(cd));
	return 0;
#else
	struct char_device_struct *cd;
	cd = __register_chrdev_region(0, baseminor, count, name);
	if (IS_ERR(cd))
		return PTR_ERR(cd);
	*dev = MKDEV(cd->major, cd->baseminor);
	return 0;
#endif
}

/**
 * __register_chrdev() - create and register a cdev occupying a range of minors
 * @major: major device number or 0 for dynamic allocation
 * @baseminor: first of the requested range of minor numbers
 * @count: the number of minor numbers required
 * @name: name of this range of devices
 * @fops: file operations associated with this devices
 *
 * If @major == 0 this functions will dynamically allocate a major and return
 * its number.
 *
 * If @major > 0 this function will attempt to reserve a device with the given
 * major number and will return zero on success.
 *
 * Returns a -ve errno on failure.
 *
 * The name of this device has nothing to do with the name of the device in
 * /dev. It only helps to keep track of the different owners of devices. If
 * your module name has only one type of devices it's ok to use e.g. the name
 * of the module here.
 */
int __register_chrdev(unsigned int major, unsigned int baseminor,
		      unsigned int count, const char *name,
		      const struct file_operations *fops)
{
#ifdef __SAFE_C__
	struct char_device_struct *_Unchecked cd;
	unsigned int cd_major;
	struct cdev *_Owned __safec_nullable cdev;
#else
	struct char_device_struct *cd;
	struct cdev *__safec_nullable cdev;
#endif
	int err = -ENOMEM;

	cd = __register_chrdev_region(major, baseminor, count, name);
#ifdef __SAFE_C__
	if (__safec_chrdev_is_err(cd))
		return __safec_chrdev_err(cd);
	cd_major = __safec_chrdev_major(cd);
	cdev = __safec_cdev_alloc();
#else
	if (IS_ERR(cd))
		return PTR_ERR(cd);
	cdev = cdev_alloc();
#endif
	if (!cdev)
		goto out2;

#ifdef __SAFE_C__
	__safec_cdev_set_ops(cdev, fops);
#else
	cdev->owner = fops->owner;
	cdev->ops = fops;
#endif
#ifdef __SAFE_C__
	err = __safec_cdev_set_name(cdev, name);
#else
	err = kobject_set_name(&cdev->kobj, "%s", name);
#endif
	if (err)
		goto out;

#ifdef __SAFE_C__
	err = cdev_add(cdev, MKDEV(cd_major, baseminor), count);
#else
	err = cdev_add(cdev, MKDEV(cd->major, baseminor), count);
#endif
	if (err)
		goto out;

#ifdef __SAFE_C__
	__safec_chrdev_set_cdev(cd, cdev);
	return major ? 0 : cd_major;
#else
	cd->cdev = cdev;
	return major ? 0 : cd->major;
#endif
out:
#ifdef __SAFE_C__
	__safec_cdev_put_owned(cdev);
#else
	kobject_put(&cdev->kobj);
#endif
out2:
	{
#ifdef __SAFE_C__
		struct char_device_struct *_Owned __safec_nullable old;

		old = __unregister_chrdev_region(cd_major, baseminor, count);
		if (old)
			__safec_free_chrdev(old);
#else
		struct char_device_struct *__safec_nullable old;

		old = __unregister_chrdev_region(cd->major, baseminor, count);
		if (old)
			kfree(old);
#endif
	}
	return err;
}

/**
 * unregister_chrdev_region() - unregister a range of device numbers
 * @from: the first in the range of numbers to unregister
 * @count: the number of device numbers to unregister
 *
 * This function will unregister a range of @count device numbers,
 * starting with @from.  The caller should normally be the one who
 * allocated those numbers in the first place...
 */
void unregister_chrdev_region(dev_t from, unsigned count)
{
	dev_t to = from + count;
	dev_t n, next;

	for (n = from; n < to; n = next) {
#ifdef __SAFE_C__
		struct char_device_struct *_Owned __safec_nullable cd;

		next = MKDEV(MAJOR(n)+1, 0);
		if (next > to)
			next = to;
		cd = __unregister_chrdev_region(MAJOR(n), MINOR(n), next - n);
		if (cd)
			__safec_free_chrdev(cd);
#else
		struct char_device_struct *__safec_nullable cd;

		next = MKDEV(MAJOR(n)+1, 0);
		if (next > to)
			next = to;
		cd = __unregister_chrdev_region(MAJOR(n), MINOR(n), next - n);
		if (cd)
			kfree(cd);
#endif
	}
}

/**
 * __unregister_chrdev - unregister and destroy a cdev
 * @major: major device number
 * @baseminor: first of the range of minor numbers
 * @count: the number of minor numbers this cdev is occupying
 * @name: name of this range of devices
 *
 * Unregister and destroy the cdev occupying the region described by
 * @major, @baseminor and @count.  This function undoes what
 * __register_chrdev() did.
 */
void __unregister_chrdev(unsigned int major, unsigned int baseminor,
			 unsigned int count, const char *name)
{
#ifdef __SAFE_C__
	struct char_device_struct *_Owned __safec_nullable cd;

	cd = __unregister_chrdev_region(major, baseminor, count);
	if (cd) {
		struct cdev *__safec_nullable cdev = __safec_chrdev_get_cdev(cd);

		if (cdev)
			cdev_del(cdev);
		__safec_free_chrdev(cd);
	}
#else
	struct char_device_struct *__safec_nullable cd;

	cd = __unregister_chrdev_region(major, baseminor, count);
	if (cd) {
		struct cdev *__safec_nullable cdev = cd->cdev;

		if (cdev)
			cdev_del(cdev);
		kfree(cd);
	}
#endif
}

#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static __cacheline_aligned_in_smp spinlock_t cdev_lock = __SPIN_LOCK_INITIALIZER(cdev_lock);
#else
__unsafe static __cacheline_aligned_in_smp DEFINE_SPINLOCK(cdev_lock);
#endif

#ifdef __SAFE_C__
static __always_inline struct kobject *__safec_nullable
__safec_cdev_get_kobj(struct cdev *p)
{
	struct module *_Unchecked __safec_nullable owner;
	struct kobject *__safec_nullable kobj;

	__unsafe {
		owner = p->owner;
		if (!try_module_get(owner))
			return NULL;
	}
	kobj = kobject_get_unless_zero(&p->kobj);
	if (!kobj)
		__unsafe { module_put(owner); }
	return kobj;
}

static __always_inline void
__safec_cdev_put_owner(struct cdev *p)
{
	struct module *_Unchecked __safec_nullable owner;

	__unsafe { owner = p->owner; }
	kobject_put(&p->kobj);
	__unsafe { module_put(owner); }
}

__unsafe static __always_inline struct cdev *__safec_nullable
__safec_inode_cdev(const struct inode *inode)
{
	return inode->i_cdev;
}

__unsafe static __always_inline struct cdev *
__safec_inode_attach_cdev(struct inode *inode, struct cdev *new)
{
	struct cdev *__safec_nullable p = inode->i_cdev;

	if (!p) {
		inode->i_cdev = p = new;
		list_add(&inode->i_devices, &p->list);
	}
	return p;
}

static __always_inline void
__safec_kobject_get_parent(struct kobject *kobj)
{
	__unsafe { kobject_get(kobj->parent); }
}

static __always_inline void
__safec_kobject_put_parent(struct kobject *kobj)
{
	__unsafe { kobject_put(kobj->parent); }
}

__unsafe static __always_inline void
__safec_free_cdev_dynamic(struct cdev *p)
{
	kfree(p);
}

__unsafe static __always_inline struct cdev *
__safec_kobj_to_cdev(struct kobject *kobj)
{
	return container_of(kobj, struct cdev, kobj);
}

__unsafe static __always_inline const struct file_operations *__safec_nullable
__safec_cdev_fops_get(const struct cdev *p)
{
	return fops_get(p->ops);
}

__unsafe static __always_inline void
__safec_replace_fops(struct file *filp, const struct file_operations *fops)
{
	replace_fops(filp, fops);
}

__unsafe static __always_inline int
__safec_filp_open(struct inode *inode, struct file *filp)
{
	if (filp->f_op->open)
		return filp->f_op->open(inode, filp);
	return 0;
}

__unsafe static __always_inline void
__safec_cd_forget(struct inode *inode)
{
	list_del_init(&inode->i_devices);
	inode->i_cdev = NULL;
	inode->i_mapping = &inode->i_data;
}

__unsafe static __always_inline void
__safec_cdev_purge_one(struct cdev *cdev)
{
	struct inode *inode = container_of(cdev->list.next, struct inode, i_devices);

	list_del_init(&inode->i_devices);
	inode->i_cdev = NULL;
}

__unsafe static __always_inline struct cdev *__safec_nullable
__safec_void_to_cdev(void *__safec_nullable data)
{
	return data;
}

__unsafe static __always_inline int
__safec_kobj_map_cdev(dev_t dev, unsigned count,
		      kobj_probe_t *probe, int (*lock)(dev_t, void *),
		      struct cdev *p)
{
	return kobj_map(cdev_map, dev, count, NULL, probe, lock, (void *)p);
}

__unsafe static __always_inline void
__safec_cdev_zero(struct cdev *cdev)
{
	memset(cdev, 0, sizeof *cdev);
}

__unsafe static __always_inline void
__safec_request_char_major(dev_t dev)
{
	if (request_module("char-major-%d-%d", MAJOR(dev), MINOR(dev)) > 0)
		/* Make old-style 2.4 aliases work */
		request_module("char-major-%d", MAJOR(dev));
}
#endif

static struct kobject *__safec_nullable cdev_get(struct cdev *p)
{
#ifdef __SAFE_C__
	return __safec_cdev_get_kobj(p);
#else
	struct module *__safec_nullable owner = p->owner;
	struct kobject *__safec_nullable kobj;

	if (!try_module_get(owner))
		return NULL;
	kobj = kobject_get_unless_zero(&p->kobj);
	if (!kobj)
		module_put(owner);
	return kobj;
#endif
}

void cdev_put(struct cdev *__safec_nullable p)
{
	if (p) {
#ifdef __SAFE_C__
		__safec_cdev_put_owner(p);
#else
		struct module *__safec_nullable owner = p->owner;
		kobject_put(&p->kobj);
		module_put(owner);
#endif
	}
}

/*
 * Called every time a character special file is opened
 */
static int chrdev_open(struct inode *inode, struct file *filp)
{
	const struct file_operations *fops;
#ifdef __SAFE_C__
	struct cdev *_Unchecked __safec_nullable p;
	struct cdev *__safec_nullable new = NULL;
	int ret = 0;

	spin_lock(&cdev_lock);
	p = __safec_inode_cdev(inode);
	if (!p) {
		struct kobject *__safec_nullable kobj;
		int idx;
		spin_unlock(&cdev_lock);
		__unsafe { kobj = kobj_lookup(cdev_map, inode->i_rdev, &idx); }
		if (!kobj)
			return -ENXIO;
		{
			struct cdev *new_cdev = __safec_kobj_to_cdev(kobj);
			struct cdev *cur;

			spin_lock(&cdev_lock);
			cur = __safec_inode_attach_cdev(inode, new_cdev);
			p = cur;
			if (cur != new_cdev) {
				new = new_cdev;
				if (!cdev_get(cur))
					ret = -ENXIO;
			}
		}
	} else {
		bool got;
		__unsafe { got = cdev_get(p) != NULL; }
		if (!got)
			ret = -ENXIO;
	}
	spin_unlock(&cdev_lock);
	cdev_put(new);
	if (ret)
		return ret;
	if (!p)
		return -ENXIO;

	ret = -ENXIO;
	__unsafe { fops = __safec_cdev_fops_get(p); }
	if (!fops)
		goto out_cdev_put;

	__safec_replace_fops(filp, fops);
	ret = __safec_filp_open(inode, filp);
	if (ret)
		goto out_cdev_put;

	return 0;

 out_cdev_put:
	__unsafe { cdev_put(p); }
	return ret;
#else
	struct cdev *__safec_nullable p;
	struct cdev *__safec_nullable new = NULL;
	int ret = 0;

	spin_lock(&cdev_lock);
	p = inode->i_cdev;
	if (!p) {
		struct kobject *__safec_nullable kobj;
		int idx;
		spin_unlock(&cdev_lock);
		kobj = kobj_lookup(cdev_map, inode->i_rdev, &idx);
		if (!kobj)
			return -ENXIO;
		new = container_of(kobj, struct cdev, kobj);
		spin_lock(&cdev_lock);
		/* Check i_cdev again in case somebody beat us to it while
		   we dropped the lock. */
		p = inode->i_cdev;
		if (!p) {
			inode->i_cdev = p = new;
			list_add(&inode->i_devices, &p->list);
			new = NULL;
		} else if (!cdev_get(p))
			ret = -ENXIO;
	} else if (!cdev_get(p))
		ret = -ENXIO;
	spin_unlock(&cdev_lock);
	cdev_put(new);
	if (ret)
		return ret;
	if (!p)
		return -ENXIO;

	ret = -ENXIO;
	fops = fops_get(p->ops);
	if (!fops)
		goto out_cdev_put;

	replace_fops(filp, fops);
	if (filp->f_op->open) {
		ret = filp->f_op->open(inode, filp);
		if (ret)
			goto out_cdev_put;
	}

	return 0;

 out_cdev_put:
	cdev_put(p);
	return ret;
#endif
}

void cd_forget(struct inode *inode)
{
	spin_lock(&cdev_lock);
#ifdef __SAFE_C__
	__safec_cd_forget(inode);
#else
	list_del_init(&inode->i_devices);
	inode->i_cdev = NULL;
	inode->i_mapping = &inode->i_data;
#endif
	spin_unlock(&cdev_lock);
}

static void cdev_purge(struct cdev *cdev)
{
	spin_lock(&cdev_lock);
	while (!list_empty(&cdev->list)) {
#ifdef __SAFE_C__
		__safec_cdev_purge_one(cdev);
#else
		struct inode *inode;
		inode = container_of(cdev->list.next, struct inode, i_devices);
		list_del_init(&inode->i_devices);
		inode->i_cdev = NULL;
#endif
	}
	spin_unlock(&cdev_lock);
}

/*
 * Dummy default file-operations: the only thing this does
 * is contain the open that then fills in the correct operations
 * depending on the special file...
 */
const struct file_operations def_chr_fops = {
	.open = chrdev_open,
	.llseek = noop_llseek,
};

__unsafe static struct kobject *__safec_nullable exact_match(dev_t dev, int *part,
								 void *__safec_nullable data)
{
	struct cdev *__single __safec_nullable p = data;

	if (!p)
		return NULL;
	return &p->kobj;
}

static int exact_lock(dev_t dev, void *__safec_nullable data)
{
	struct cdev *__single __safec_nullable p;

#ifdef __SAFE_C__
	p = __safec_void_to_cdev(data);
#else
	p = data;
#endif
	if (!p)
		return -1;
	return cdev_get(p) ? 0 : -1;
}

/**
 * cdev_add() - add a char device to the system
 * @p: the cdev structure for the device
 * @dev: the first device number for which this device is responsible
 * @count: the number of consecutive minor numbers corresponding to this
 *         device
 *
 * cdev_add() adds the device represented by @p to the system, making it
 * live immediately.  A negative error code is returned on failure.
 */
int cdev_add(struct cdev *p, dev_t dev, unsigned count)
{
	int error;

	p->dev = dev;
	p->count = count;

	if (WARN_ON(dev == WHITEOUT_DEV)) {
		error = -EBUSY;
		goto err;
	}

#ifdef __SAFE_C__
	error = __safec_kobj_map_cdev(dev, count, exact_match, exact_lock, p);
#else
	error = kobj_map(cdev_map, dev, count, NULL,
			 exact_match, exact_lock, p);
#endif
	if (error)
		goto err;

#ifdef __SAFE_C__
	__safec_kobject_get_parent(&p->kobj);
#else
	kobject_get(p->kobj.parent);
#endif

	return 0;

err:
#ifdef __SAFE_C__
	__unsafe {
		if (p->kobj.name) {
			kfree_const(__unsafe_null_terminated_to_indexable(p->kobj.name));
			p->kobj.name = NULL;
		}
	}
#else
	kfree_const(p->kobj.name);
	p->kobj.name = NULL;
#endif
	return error;
}

/**
 * cdev_set_parent() - set the parent kobject for a char device
 * @p: the cdev structure
 * @kobj: the kobject to take a reference to
 *
 * cdev_set_parent() sets a parent kobject which will be referenced
 * appropriately so the parent is not freed before the cdev. This
 * should be called before cdev_add.
 */
void cdev_set_parent(struct cdev *p, struct kobject *kobj)
{
	WARN_ON(!kobj->state_initialized);
	p->kobj.parent = kobj;
}

/**
 * cdev_device_add() - add a char device and it's corresponding
 *	struct device, linkink
 * @dev: the device structure
 * @cdev: the cdev structure
 *
 * cdev_device_add() adds the char device represented by @cdev to the system,
 * just as cdev_add does. It then adds @dev to the system using device_add
 * The dev_t for the char device will be taken from the struct device which
 * needs to be initialized first. This helper function correctly takes a
 * reference to the parent device so the parent will not get released until
 * all references to the cdev are released.
 *
 * This helper uses dev->devt for the device number. If it is not set
 * it will not add the cdev and it will be equivalent to device_add.
 *
 * This function should be used whenever the struct cdev and the
 * struct device are members of the same structure whose lifetime is
 * managed by the struct device.
 *
 * NOTE: Callers must assume that userspace was able to open the cdev and
 * can call cdev fops callbacks at any time, even if this function fails.
 */
int cdev_device_add(struct cdev *cdev, struct device *dev)
{
	int rc = 0;

	if (dev->devt) {
		cdev_set_parent(cdev, &dev->kobj);

		rc = cdev_add(cdev, dev->devt, 1);
		if (rc)
			return rc;
	}

	rc = device_add(dev);
	if (rc && dev->devt)
		cdev_del(cdev);

	return rc;
}

/**
 * cdev_device_del() - inverse of cdev_device_add
 * @cdev: the cdev structure
 * @dev: the device structure
 *
 * cdev_device_del() is a helper function to call cdev_del and device_del.
 * It should be used whenever cdev_device_add is used.
 *
 * If dev->devt is not set it will not remove the cdev and will be equivalent
 * to device_del.
 *
 * NOTE: This guarantees that associated sysfs callbacks are not running
 * or runnable, however any cdevs already open will remain and their fops
 * will still be callable even after this function returns.
 */
void cdev_device_del(struct cdev *cdev, struct device *dev)
{
	device_del(dev);
	if (dev->devt)
		cdev_del(cdev);
}

static void cdev_unmap(dev_t dev, unsigned count)
{
	__unsafe { kobj_unmap(cdev_map, dev, count); }
}

/**
 * cdev_del() - remove a cdev from the system
 * @p: the cdev structure to be removed
 *
 * cdev_del() removes @p from the system, possibly freeing the structure
 * itself.
 *
 * NOTE: This guarantees that cdev device will no longer be able to be
 * opened, however any cdevs already open will remain and their fops will
 * still be callable even after cdev_del returns.
 */
void cdev_del(struct cdev *p)
{
	cdev_unmap(p->dev, p->count);
	kobject_put(&p->kobj);
}


static void cdev_default_release(struct kobject *kobj)
{
#ifdef __SAFE_C__
	struct cdev *p = __safec_kobj_to_cdev(kobj);

	cdev_purge(p);
	__safec_kobject_put_parent(kobj);
#else
	struct cdev *p = container_of(kobj, struct cdev, kobj);
	struct kobject *__safec_nullable parent = kobj->parent;

	cdev_purge(p);
	kobject_put(parent);
#endif
}

static void cdev_dynamic_release(struct kobject *kobj)
{
#ifdef __SAFE_C__
	struct cdev *p = __safec_kobj_to_cdev(kobj);

	cdev_purge(p);
	__safec_free_cdev_dynamic(p);
	__safec_kobject_put_parent(kobj);
#else
	struct cdev *p = container_of(kobj, struct cdev, kobj);
	struct kobject *__safec_nullable parent = kobj->parent;

	cdev_purge(p);
	kfree(p);
	kobject_put(parent);
#endif
}

static const struct kobj_type ktype_cdev_default = {
	.release	= cdev_default_release,
};

static const struct kobj_type ktype_cdev_dynamic = {
	.release	= cdev_dynamic_release,
};

/**
 * cdev_alloc() - allocate a cdev structure
 *
 * Allocates and returns a cdev structure, or NULL on failure.
 */
__unsafe struct cdev *__safec_nullable cdev_alloc(void)
{
	struct cdev *__safec_nullable p = kzalloc_obj(struct cdev);
	if (p) {
		INIT_LIST_HEAD(&p->list);
		kobject_init(&p->kobj, &ktype_cdev_dynamic);
	}
	return p;
}

/**
 * cdev_init() - initialize a cdev structure
 * @cdev: the structure to initialize
 * @fops: the file_operations for this device
 *
 * Initializes @cdev, remembering @fops, making it ready to add to the
 * system with cdev_add().
 */
void cdev_init(struct cdev *cdev, const struct file_operations *fops)
{
#ifdef __SAFE_C__
	__safec_cdev_zero(cdev);
#else
	memset(cdev, 0, sizeof *cdev);
#endif
	INIT_LIST_HEAD(&cdev->list);
	kobject_init(&cdev->kobj, &ktype_cdev_default);
	__unsafe { cdev->ops = fops; }
}

static struct kobject *__safec_nullable base_probe(dev_t dev, int *part,
						    void *__safec_nullable data)
{
#ifdef __SAFE_C__
	__safec_request_char_major(dev);
#else
	if (request_module("char-major-%d-%d", MAJOR(dev), MINOR(dev)) > 0)
		/* Make old-style 2.4 aliases work */
		request_module("char-major-%d", MAJOR(dev));
#endif
	return NULL;
}

void __init chrdev_init(void)
{
	cdev_map = kobj_map_init(base_probe, &chrdevs_lock);
}


/* Let modules do char dev stuff */
EXPORT_SYMBOL(register_chrdev_region);
EXPORT_SYMBOL(unregister_chrdev_region);
EXPORT_SYMBOL(alloc_chrdev_region);
EXPORT_SYMBOL(cdev_init);
EXPORT_SYMBOL(cdev_alloc);
EXPORT_SYMBOL(cdev_del);
EXPORT_SYMBOL(cdev_add);
EXPORT_SYMBOL(cdev_set_parent);
EXPORT_SYMBOL(cdev_device_add);
EXPORT_SYMBOL(cdev_device_del);
EXPORT_SYMBOL(__register_chrdev);
EXPORT_SYMBOL(__unregister_chrdev);

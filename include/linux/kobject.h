// SPDX-License-Identifier: GPL-2.0
/*
 * kobject.h - generic kernel object infrastructure.
 *
 * Copyright (c) 2002-2003 Patrick Mochel
 * Copyright (c) 2002-2003 Open Source Development Labs
 * Copyright (c) 2006-2008 Greg Kroah-Hartman <greg@kroah.com>
 * Copyright (c) 2006-2008 Novell Inc.
 *
 * Please read Documentation/core-api/kobject.rst before using the kobject
 * interface, ESPECIALLY the parts about reference counts and object
 * destructors.
 */

#ifndef _KOBJECT_H_
#define _KOBJECT_H_

#include <linux/types.h>
#include <linux/list.h>
#include <linux/sysfs.h>
#include <linux/compiler.h>
#include <linux/container_of.h>
#include <linux/spinlock.h>
#include <linux/kref.h>
#include <linux/kobject_ns.h>
#include <linux/wait.h>
#include <linux/atomic.h>
#include <linux/workqueue.h>
#include <linux/uidgid.h>

#define UEVENT_HELPER_PATH_LEN		256
#define UEVENT_NUM_ENVP			64	/* number of env pointers */
#define UEVENT_BUFFER_SIZE		2048	/* buffer for the variables */

#ifdef CONFIG_UEVENT_HELPER
/* path to the userspace helper executed on an event */
extern char uevent_helper __unsafe [];
#endif

/* counter to tag the uevent, read only except for the kobject core */
extern atomic64_t uevent_seqnum __unsafe;

/*
 * The actions here must match the index to the string array
 * in lib/kobject_uevent.c
 *
 * Do not add new actions here without checking with the driver-core
 * maintainers. Action strings are not meant to express subsystem
 * or device specific properties. In most cases you want to send a
 * kobject_uevent_env(kobj, KOBJ_CHANGE, env) with additional event
 * specific variables added to the event environment.
 */
enum kobject_action {
	KOBJ_ADD,
	KOBJ_REMOVE,
	KOBJ_CHANGE,
	KOBJ_MOVE,
	KOBJ_ONLINE,
	KOBJ_OFFLINE,
	KOBJ_BIND,
	KOBJ_UNBIND,
};

struct kobj_type;

struct kobject {
	const char		*_Unchecked __safec_nullable name;
	struct list_head	entry;
	struct kobject		*_Unchecked __safec_nullable parent;
	struct kset		*_Unchecked __safec_nullable kset;
	const struct kobj_type	*_Unchecked __safec_nullable ktype;
	struct kernfs_node	*_Unchecked __safec_nullable sd; /* sysfs directory entry */
	struct kref		kref;

	unsigned int state_initialized:1;
	unsigned int state_in_sysfs:1;
	unsigned int state_add_uevent_sent:1;
	unsigned int state_remove_uevent_sent:1;
	unsigned int uevent_suppress:1;

#ifdef CONFIG_DEBUG_KOBJECT_RELEASE
	struct delayed_work	release;
#endif
};

__printf(2, 3) int kobject_set_name(struct kobject *kobj, const char *name, ...);
__printf(2, 0) int kobject_set_name_vargs(struct kobject *kobj,
					   const char *__safec_nullable fmt,
					   va_list vargs);

static inline const char *__safec_nullable kobject_name(const struct kobject *kobj)
{
	__unsafe {
		return kobj->name;
	}
}

void kobject_init(struct kobject *kobj, const struct kobj_type *ktype);
__printf(3, 4) __must_check int kobject_add(struct kobject *kobj,
					    struct kobject *__safec_nullable parent,
					    const char *__safec_nullable fmt, ...);
__printf(4, 5) __must_check int kobject_init_and_add(struct kobject *kobj,
						     const struct kobj_type *ktype,
						     struct kobject *__safec_nullable parent,
						     const char *__safec_nullable fmt, ...);

void kobject_del(struct kobject *__safec_nullable kobj);

struct kobject *__safec_nullable __must_check kobject_create_and_add(const char *name,
								    struct kobject *__safec_nullable parent);

int __must_check kobject_rename(struct kobject *, const char *new_name);
int __must_check kobject_move(struct kobject *, struct kobject *__safec_nullable);

struct kobject *__safec_nullable kobject_get(struct kobject *__safec_nullable kobj);
struct kobject *__safec_nullable __must_check kobject_get_unless_zero(struct kobject *__safec_nullable kobj);
void kobject_put(struct kobject *__safec_nullable kobj);

const struct ns_common *__safec_nullable kobject_namespace(const struct kobject *kobj);
void kobject_get_ownership(const struct kobject *kobj, kuid_t *uid, kgid_t *gid);
char *__safec_nullable kobject_get_path(const struct kobject *kobj, gfp_t flag);

struct kobj_uevent_env {
	char *_Unchecked argv[3];
	char *_Unchecked envp[UEVENT_NUM_ENVP];
	int envp_idx;
	char buf[UEVENT_BUFFER_SIZE];
	int buflen;
};

struct kset_uevent_ops {
	int (*__safec_nullable const filter)(const struct kobject *kobj);
	const char *__safec_nullable (*__safec_nullable const name)(const struct kobject *kobj);
	int (*__safec_nullable const uevent)(const struct kobject *kobj, struct kobj_uevent_env *env);
};

struct kobj_attribute {
	struct attribute attr;
	__SYSFS_FUNCTION_ALTERNATIVE(
		ssize_t (*__safec_nullable show)(struct kobject *kobj, struct kobj_attribute *attr, char *buf);
		ssize_t (*__safec_nullable show_const)(struct kobject *kobj, const struct kobj_attribute *attr,
				      char *buf);
	);
	__SYSFS_FUNCTION_ALTERNATIVE(
		ssize_t (*__safec_nullable store)(struct kobject *kobj, struct kobj_attribute *attr,
				 const char *buf, size_t count);
		ssize_t (*__safec_nullable store_const)(struct kobject *kobj, const struct kobj_attribute *attr,
				       const char *buf, size_t count);
	);
};

typedef ssize_t __kobj_show_handler_const(struct kobject *kobj, const struct kobj_attribute *attr,
					  char *buf);
typedef ssize_t __kobj_store_handler_const(struct kobject *kobj, const struct kobj_attribute *attr,
					   const char *buf, size_t count);

#if defined(CONFIG_CFI) || defined(__SAFE_C__)

#define __KOBJ_ATTR_SHOW_STORE(_show, _store)						\
	.show		= _Generic(_show,						\
			  __kobj_show_handler_const * : NULL,				\
			  default : _show						\
	),										\
	.show_const	= _Generic(_show,						\
			  __kobj_show_handler_const * : _show,				\
			  default : NULL						\
	),										\
	.store		= _Generic(_store,						\
			  __kobj_store_handler_const * : NULL,				\
			  default : _store						\
	),										\
	.store_const	= _Generic(_store,						\
			  __kobj_store_handler_const * : _store,			\
			  default : NULL \
	),

#else

#define __KOBJ_ATTR_SHOW_STORE(_show, _store)						\
	.show		= _Generic(_show,						\
			  __kobj_show_handler_const * : (void *)_show,			\
			  default : _show						\
	),										\
	.store		= _Generic(_store,						\
			  __kobj_store_handler_const * : (void *)_store,		\
			  default : _store						\
	),										\

#endif

#define __KOBJ_ATTR(_name, _mode, _show, _store) {			\
	.attr	= { .name = __stringify(_name),				\
		    .mode = VERIFY_OCTAL_PERMISSIONS(_mode) },		\
	__KOBJ_ATTR_SHOW_STORE(_show, _store)				\
}

#define __KOBJ_ATTR_RO_MODE(_name, _mode)				\
	__KOBJ_ATTR(_name, _mode, _name##_show, NULL)

#define __KOBJ_ATTR_RO(_name)						\
	__KOBJ_ATTR_RO_MODE(_name, 0444)

#define __KOBJ_ATTR_RW_MODE(_name, _mode)				\
	__KOBJ_ATTR(_name, _mode, _name##_show, _name##_store)

#define __KOBJ_ATTR_WO(_name)						\
	__KOBJ_ATTR(_name, 0200, NULL, _name##_store)

#define __KOBJ_ATTR_RW(_name)						\
	__KOBJ_ATTR(_name, 0644, _name##_show, _name##_store)

extern const struct sysfs_ops kobj_sysfs_ops;

struct sock;

/**
 * struct kset - a set of kobjects of a specific type, belonging to a specific subsystem.
 *
 * A kset defines a group of kobjects.  They can be individually
 * different "types" but overall these kobjects all want to be grouped
 * together and operated on in the same manner.  ksets are used to
 * define the attribute callbacks and other common events that happen to
 * a kobject.
 *
 * @list: the list of all kobjects for this kset
 * @list_lock: a lock for iterating over the kobjects
 * @kobj: the embedded kobject for this kset (recursion, isn't it fun...)
 * @uevent_ops: the set of uevent operations for this kset.  These are
 * called whenever a kobject has something happen to it so that the kset
 * can add new environment variables, or filter out the uevents if so
 * desired.
 */
struct kset {
	struct list_head list;
	spinlock_t list_lock;
	struct kobject kobj;
	const struct kset_uevent_ops *_Unchecked __safec_nullable uevent_ops;
} __randomize_layout;

void kset_init(struct kset *kset);
int __must_check kset_register(struct kset *kset);
void kset_unregister(struct kset *kset);
struct kset *__safec_nullable __must_check kset_create_and_add(const char *name,
							      const struct kset_uevent_ops *__safec_nullable u,
							      struct kobject *__safec_nullable parent_kobj);

__unsafe static inline struct kset *__safec_to_kset(struct kobject *kobj)
{
	return container_of(kobj, struct kset, kobj);
}

static inline struct kset *__safec_nullable to_kset(struct kobject *__safec_nullable kobj)
{
	if (!kobj)
		return NULL;
	return __safec_to_kset(kobj);
}

static inline struct kset *__safec_nullable kset_get(struct kset *__safec_nullable k)
{
	return k ? to_kset(kobject_get(&k->kobj)) : NULL;
}

static inline void kset_put(struct kset *__safec_nullable k)
{
	if (k)
		kobject_put(&k->kobj);
}

static inline const struct kobj_type *__safec_nullable get_ktype(const struct kobject *kobj)
{
	__unsafe {
		return kobj->ktype;
	}
}

struct kobject *__safec_nullable kset_find_obj(struct kset *, const char *);

int kobject_uevent(struct kobject *kobj, enum kobject_action action);
#ifdef __SAFE_C__
int kobject_uevent_env(struct kobject *kobj, enum kobject_action action,
		       char *_Unchecked __safec_nullable *_Unchecked __safec_nullable envp);
#else
int kobject_uevent_env(struct kobject *kobj, enum kobject_action action,
			char *envp[]);
#endif
int kobject_synth_uevent(struct kobject *kobj, const char *buf, size_t count);

__printf(2, 3)
int add_uevent_var(struct kobj_uevent_env *env, const char *format, ...);

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct kobj_type {
	void (*__safec_nullable release)(struct kobject *kobj);
	const struct sysfs_ops *__safec_nullable sysfs_ops;
	const struct attribute_group **__safec_nullable default_groups;
	const struct kobj_ns_type_operations *__safec_nullable (*__safec_nullable child_ns_type)(const struct kobject *kobj);
	const struct ns_common *__safec_nullable (*__safec_nullable namespace)(const struct kobject *kobj);
	void (*__safec_nullable get_ownership)(const struct kobject *kobj, kuid_t *uid, kgid_t *gid);
};

/* The global /sys/kernel/ kobject for people to chain off of */
extern struct kobject *__safec_nullable kernel_kobj;
/* The global /sys/kernel/mm/ kobject for people to chain off of */
extern struct kobject *__safec_nullable mm_kobj;
/* The global /sys/hypervisor/ kobject for people to chain off of */
extern struct kobject *hypervisor_kobj;
/* The global /sys/power/ kobject for people to chain off of */
extern struct kobject *power_kobj;
/* The global /sys/firmware/ kobject for people to chain off of */
extern struct kobject *__safec_nullable firmware_kobj;

#endif /* _KOBJECT_H_ */

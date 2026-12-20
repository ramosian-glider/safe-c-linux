// SPDX-License-Identifier: GPL-2.0
/*
 *  linux/drivers/base/map.c
 *
 * (C) Copyright Al Viro 2002,2003
 *
 * NOTE: data structure needs to be changed.  It works, but for large dev_t
 * it will be too slow.  It is isolated, though, so these changes will be
 * local to that file.
 */

#include <linux/module.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/kdev_t.h>
#include <linux/kobject.h>
#include <linux/kobj_map.h>

struct kobj_map {
	struct probe {
		struct probe *_Unchecked __safec_nullable next;
		dev_t dev;
		unsigned long range;
		struct module *_Unchecked __safec_nullable owner;
		kobj_probe_t *get;
		int (*__safec_nullable lock)(dev_t, void *__safec_nullable);
		void *_Unchecked __safec_nullable data;
	} *_Unchecked __safec_nullable probes[255];
	struct mutex *_Unchecked lock;
};

#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static __maybe_unused struct mutex probe_mutex = {
	.owner = ATOMIC_LONG_INIT(0),
	.wait_lock = __RAW_SPIN_LOCK_INITIALIZER(probe_mutex.wait_lock),
	.first_waiter = NULL,
	__DEBUG_MUTEX_INITIALIZER(probe_mutex)
	__DEP_MAP_MUTEX_INITIALIZER(probe_mutex)
};
#else
__unsafe static __maybe_unused DEFINE_MUTEX(probe_mutex);
#endif

#ifdef __SAFE_C__
__unsafe static inline struct probe *_Owned __bidi_indexable __safec_nullable
kobj_map_alloc_probes(unsigned int n)
{
	return __unsafe_forge_bidi_indexable(
		struct probe *_Owned __safec_nullable,
		kmalloc_objs(struct probe, n),
		n * sizeof(struct probe));
}

__unsafe static inline void kobj_map_insert_probes(struct kobj_map *domain,
						   struct probe *_Owned __bidi_indexable p,
						   unsigned int n,
						   unsigned int index,
						   unsigned long range)
{
	unsigned int i;

	for (i = 0; i < n; i++, index++) {
		struct probe *__safec_nullable *s = &domain->probes[index % 255];
		while (*s && (*s)->range < range)
			s = &(*s)->next;
		p[i].next = *s;
		*s = &p[i];
	}
}

__unsafe static inline struct probe *_Owned __safec_nullable
kobj_map_remove_probes(struct kobj_map *domain, dev_t dev, unsigned long range,
		       unsigned int n, unsigned int index)
{
	struct probe *__safec_nullable found = NULL;
	unsigned int i;

	for (i = 0; i < n; i++, index++) {
		struct probe *__safec_nullable *s;
		for (s = &domain->probes[index % 255]; *s; s = &(*s)->next) {
			struct probe *p = *s;
			if (p->dev == dev && p->range == range) {
				*s = p->next;
				if (!found)
					found = p;
				break;
			}
		}
	}
	return (struct probe *_Owned __safec_nullable)found;
}

__unsafe static inline void kobj_map_free_probe(struct probe *_Owned __safec_nullable found)
{
	if (found)
		kfree(found);
}

static inline struct probe *__safec_nullable
kobj_map_bucket_head(struct kobj_map *domain, dev_t dev)
{
	__unsafe { return domain->probes[MAJOR(dev) % 255]; }
}

static inline struct probe *__safec_nullable
kobj_map_probe_next(struct probe *p)
{
	__unsafe { return p->next; }
}

__unsafe static inline struct kobject *__safec_nullable
kobj_map_probe_call(struct kobj_map *domain,
		    struct kobject *__safec_nullable (*probe)(dev_t, int *,
							      void *__safec_nullable),
		    dev_t dev, int *index, void *__safec_nullable data)
{
	return probe(dev, index, data);
}
#endif

int kobj_map(struct kobj_map *domain, dev_t dev, unsigned long range,
	     struct module *__safec_nullable module, kobj_probe_t *probe,
	     int (*__safec_nullable lock)(dev_t, void *__safec_nullable),
	     void *__safec_nullable data)
{
	unsigned int n = MAJOR(dev + range - 1) - MAJOR(dev) + 1;
	unsigned int index = MAJOR(dev);
	unsigned int i;
#ifdef __SAFE_C__
	struct probe *_Owned __bidi_indexable __safec_nullable p;

	if (n > 255)
		n = 255;

	p = kobj_map_alloc_probes(n);
	if (p == NULL)
		return -ENOMEM;

	for (i = 0; i < n; i++) {
		p[i].owner = module;
		p[i].get = probe;
		p[i].lock = lock;
		p[i].dev = dev;
		p[i].range = range;
		p[i].data = data;
	}
	__unsafe { mutex_lock(domain->lock); }
	kobj_map_insert_probes(domain, p, n, index, range);
	__unsafe { mutex_unlock(domain->lock); }
	return 0;
#else
	struct probe *p;

	if (n > 255)
		n = 255;

	p = kmalloc_objs(struct probe, n);
	if (p == NULL)
		return -ENOMEM;

	for (i = 0; i < n; i++, p++) {
		p->owner = module;
		p->get = probe;
		p->lock = lock;
		p->dev = dev;
		p->range = range;
		p->data = data;
	}
	mutex_lock(domain->lock);
	for (i = 0, p -= n; i < n; i++, p++, index++) {
		struct probe *__safec_nullable *s = &domain->probes[index % 255];
		while (*s && (*s)->range < range)
			s = &(*s)->next;
		p->next = *s;
		*s = p;
	}
	mutex_unlock(domain->lock);
	return 0;
#endif
}

void kobj_unmap(struct kobj_map *domain, dev_t dev, unsigned long range)
{
	unsigned int n = MAJOR(dev + range - 1) - MAJOR(dev) + 1;
	unsigned int index = MAJOR(dev);
#ifdef __SAFE_C__
	struct probe *_Owned __safec_nullable found;

	if (n > 255)
		n = 255;

	__unsafe { mutex_lock(domain->lock); }
	found = kobj_map_remove_probes(domain, dev, range, n, index);
	__unsafe { mutex_unlock(domain->lock); }
	kobj_map_free_probe(found);
#else
	unsigned int i;
	struct probe *__safec_nullable found = NULL;

	if (n > 255)
		n = 255;

	mutex_lock(domain->lock);
	for (i = 0; i < n; i++, index++) {
		struct probe *__safec_nullable *s;
		for (s = &domain->probes[index % 255]; *s; s = &(*s)->next) {
			struct probe *p = *s;
			if (p->dev == dev && p->range == range) {
				*s = p->next;
				if (!found)
					found = p;
				break;
			}
		}
	}
	mutex_unlock(domain->lock);
	if (found)
		kfree(found);
#endif
}

struct kobject *__safec_nullable kobj_lookup(struct kobj_map *domain,
					     dev_t dev, int *index)
{
	struct kobject *__safec_nullable kobj;
	struct probe *__safec_nullable p;
	unsigned long best = ~0UL;

retry:
#ifdef __SAFE_C__
	__unsafe { mutex_lock(domain->lock); }
	for (p = kobj_map_bucket_head(domain, dev); p; p = kobj_map_probe_next(p)) {
#else
	mutex_lock(domain->lock);
	for (p = domain->probes[MAJOR(dev) % 255]; p; p = p->next) {
#endif
		struct kobject *__safec_nullable (*probe)(dev_t, int *,
							  void *__safec_nullable);
		struct module *__safec_nullable owner;
		void *__single __safec_nullable data;

		if (p->dev > dev || p->dev + p->range - 1 < dev)
			continue;
		if (p->range - 1 >= best)
			break;
#ifdef __SAFE_C__
		{
			bool ok;
			__unsafe { ok = try_module_get(p->owner); }
			if (!ok)
				continue;
			__unsafe {
				owner = p->owner;
				data = p->data;
			}
		}
#else
		if (!try_module_get(p->owner))
			continue;
		owner = p->owner;
		data = p->data;
#endif
		probe = p->get;
		best = p->range - 1;
		*index = dev - p->dev;
		if (p->lock && p->lock(dev, data) < 0) {
			module_put(owner);
			continue;
		}
#ifdef __SAFE_C__
		__unsafe { mutex_unlock(domain->lock); }
		kobj = kobj_map_probe_call(domain, probe, dev, index, data);
#else
		mutex_unlock(domain->lock);
		kobj = probe(dev, index, data);
#endif
		/* Currently ->owner protects _only_ ->probe() itself. */
		module_put(owner);
		if (kobj)
			return kobj;
		goto retry;
	}
#ifdef __SAFE_C__
	__unsafe { mutex_unlock(domain->lock); }
#else
	mutex_unlock(domain->lock);
#endif
	return NULL;
}

__unsafe struct kobj_map *__safec_nullable kobj_map_init(kobj_probe_t *base_probe,
							 struct mutex *lock)
{
	struct kobj_map *__safec_nullable p = kmalloc_obj(struct kobj_map);
	struct probe *__safec_nullable base = kzalloc_obj(*base);
	int i;

	if ((p == NULL) || (base == NULL)) {
		kfree(p);
		kfree(base);
		return NULL;
	}

	base->dev = 1;
	base->range = ~0;
	base->get = base_probe;
	for (i = 0; i < 255; i++)
		p->probes[i] = base;
	p->lock = lock;
	return p;
}

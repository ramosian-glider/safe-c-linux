/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kobj_map.h
 */

#ifndef _KOBJ_MAP_H_
#define _KOBJ_MAP_H_

#include <linux/mutex.h>

typedef struct kobject *__safec_nullable kobj_probe_t(dev_t, int *,
							void *__safec_nullable);
struct kobj_map;

int kobj_map(struct kobj_map *, dev_t, unsigned long,
	     struct module *__safec_nullable, kobj_probe_t *,
	     int (*__safec_nullable)(dev_t, void *__safec_nullable),
	     void *__safec_nullable);
void kobj_unmap(struct kobj_map *, dev_t, unsigned long);
struct kobject *__safec_nullable kobj_lookup(struct kobj_map *, dev_t, int *);
struct kobj_map *__safec_nullable kobj_map_init(kobj_probe_t *, struct mutex *);

#endif /* _KOBJ_MAP_H_ */

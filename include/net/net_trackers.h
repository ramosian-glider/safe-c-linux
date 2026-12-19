/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __NET_NET_TRACKERS_H
#define __NET_NET_TRACKERS_H
#include <linux/ref_tracker.h>

#ifdef CONFIG_NET_DEV_REFCNT_TRACKER
typedef struct ref_tracker *netdevice_tracker;
#else
#ifdef __SAFE_C__
/*
 * Safe-C (-fbounds-safety) crashes in CGRecordLayout::getLLVMFieldNo when
 * taking the address of a zero-sized struct member (&obj->dev_tracker).
 */
typedef struct { u8 __safec_dummy; } netdevice_tracker;
#else
typedef struct {} netdevice_tracker;
#endif
#endif

#ifdef CONFIG_NET_NS_REFCNT_TRACKER
typedef struct ref_tracker *netns_tracker;
#else
#ifdef __SAFE_C__
typedef struct { u8 __safec_dummy; } netns_tracker;
#else
typedef struct {} netns_tracker;
#endif
#endif

#endif /* __NET_NET_TRACKERS_H */

/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __LINUX_SPINLOCK_LEGACY_H
#define __LINUX_SPINLOCK_LEGACY_H
#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif
int __alloc_bucket_spinlocks(spinlock_t **locks, unsigned int *lock_mask,
			     size_t max_size, unsigned int cpu_mult,
			     gfp_t gfp, const char *name,
			     struct lock_class_key *key);
#endif

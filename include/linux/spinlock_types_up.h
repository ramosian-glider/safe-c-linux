#ifndef __LINUX_SPINLOCK_TYPES_UP_H
#define __LINUX_SPINLOCK_TYPES_UP_H

#ifndef __LINUX_SPINLOCK_TYPES_RAW_H
# error "Please do not include this file directly."
#endif

/*
 * include/linux/spinlock_types_up.h - spinlock type definitions for UP
 *
 * portions Copyright 2005, Red Hat, Inc., Ingo Molnar
 * Released under the General Public License (GPL).
 */

#ifdef CONFIG_DEBUG_SPINLOCK

typedef struct {
	volatile unsigned int slock;
} arch_spinlock_t;

#define __ARCH_SPIN_LOCK_UNLOCKED { 1 }

#else

#ifdef __SAFE_C__
/*
 * Safe-C (-fbounds-safety) crashes in CGRecordLayout::getLLVMFieldNo when
 * taking the address of a zero-sized struct member (&obj->lock). Give UP
 * locks a 1-byte dummy field under __SAFE_C__ so FieldInfo is populated.
 */
typedef struct { u8 __safec_dummy; } arch_spinlock_t;

#define __ARCH_SPIN_LOCK_UNLOCKED { 0 }

#else

typedef struct { } arch_spinlock_t;

#define __ARCH_SPIN_LOCK_UNLOCKED { }

#endif

#endif

#ifdef __SAFE_C__
typedef struct {
	u8 __safec_dummy;
} arch_rwlock_t;

#define __ARCH_RW_LOCK_UNLOCKED { 0 }
#else
typedef struct {
	/* no debug version on UP */
} arch_rwlock_t;

#define __ARCH_RW_LOCK_UNLOCKED { }
#endif

#endif /* __LINUX_SPINLOCK_TYPES_UP_H */

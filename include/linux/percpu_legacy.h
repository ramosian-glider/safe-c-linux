/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __LINUX_PERCPU_LEGACY_H
#define __LINUX_PERCPU_LEGACY_H

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

extern void *__safec_nullable pcpu_base_addr;
extern const unsigned long *__unsafe_indexable __safec_nullable pcpu_unit_offsets;

#endif /* __LINUX_PERCPU_LEGACY_H */

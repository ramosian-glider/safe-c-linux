/* SPDX-License-Identifier: GPL-2.0 */

#ifndef __LINUX_INITRD_H
#define __LINUX_INITRD_H

/* starting block # of image */
__unsafe extern int rd_image_start;

/* size of a single RAM disk */
__unsafe extern unsigned long rd_size;

/* 1 if it is not an error if initrd_start < memory_start */
__unsafe extern int initrd_below_start_ok;

/* free_initrd_mem always gets called with the next two as arguments.. */
__unsafe extern unsigned long initrd_start, initrd_end;
extern void free_initrd_mem(unsigned long, unsigned long);

#ifdef CONFIG_BLK_DEV_INITRD
/* initrd_end before trailing data (e.g. bootconfig) was trimmed off */
__unsafe extern unsigned long initrd_mem_end;
extern void __init reserve_initrd_mem(void);
extern void wait_for_initramfs(void);
#else
static inline void __init reserve_initrd_mem(void) {}
static inline void wait_for_initramfs(void) {}
#endif

__unsafe extern phys_addr_t phys_initrd_start;
__unsafe extern unsigned long phys_initrd_size;

__unsafe extern char __initramfs_start[];
__unsafe extern unsigned long __initramfs_size;

void console_on_rootfs(void);

#endif /* __LINUX_INITRD_H */

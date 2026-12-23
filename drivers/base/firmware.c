// SPDX-License-Identifier: GPL-2.0
/*
 * firmware.c - firmware subsystem hoohaw.
 *
 * Copyright (c) 2002-3 Patrick Mochel
 * Copyright (c) 2002-3 Open Source Development Labs
 * Copyright (c) 2007 Greg Kroah-Hartman <gregkh@suse.de>
 * Copyright (c) 2007 Novell Inc.
 */
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/device.h>

#include "base.h"

#ifdef __SAFE_C__
struct safec_firmware_kobj_box {
	struct kobject *_Unchecked __safec_nullable ptr;
};
__unsafe struct safec_firmware_kobj_box __safec_firmware_kobj_box;
__unsafe __asm__(".globl firmware_kobj\n\t.set firmware_kobj, __safec_firmware_kobj_box");
__ADDRESSABLE(__safec_firmware_kobj_box)
__unsafe asm(__stringify(___EXPORT_SYMBOL(firmware_kobj, "GPL", "")));
#define firmware_kobj (__safec_firmware_kobj_box.ptr)
#else
struct kobject *__safec_nullable firmware_kobj;
EXPORT_SYMBOL_GPL(firmware_kobj);
#endif

int __init firmware_init(void)
{
	firmware_kobj = kobject_create_and_add("firmware", NULL);
	if (!firmware_kobj)
		return -ENOMEM;
	return 0;
}

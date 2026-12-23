// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *  HID support for Linux
 *
 *  Copyright (c) 1999 Andreas Gal
 *  Copyright (c) 2000-2005 Vojtech Pavlik <vojtech@suse.cz>
 *  Copyright (c) 2005 Michael Haboustak <mike-@cinci.rr.com> for Concept2, Inc
 *  Copyright (c) 2007-2008 Oliver Neukum
 *  Copyright (c) 2006-2012 Jiri Kosina
 *  Copyright (c) 2012 Henrik Rydberg
 */

/*
 */

#include <linux/module.h>
#include <linux/slab.h>
#include <linux/kernel.h>
#include <linux/unaligned.h>
#include <asm/byteorder.h>

#include <linux/hid.h>

__unsafe static struct hid_driver hid_generic;

#ifdef __SAFE_C__
__unsafe static __always_inline struct hid_driver *
hid_generic_to_driver(struct device_driver *drv)
{
	return to_hid_driver(drv);
}

__unsafe static __always_inline struct hid_device *__single
hid_generic_hdev(void *data)
{
	return data;
}
#endif

static int __check_hid_generic(struct device_driver *drv, void *data)
{
#ifdef __SAFE_C__
	struct hid_driver *hdrv = hid_generic_to_driver(drv);
	struct hid_device *__single hdev = hid_generic_hdev(data);
#else
	struct hid_driver *hdrv = to_hid_driver(drv);
	struct hid_device *hdev = data;
#endif

	if (hdrv == &hid_generic)
		return 0;

	return hid_match_device(hdev, hdrv) != NULL;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
hid_generic_has_other_drv(struct hid_device *hdev)
{
	return bus_for_each_drv(&hid_bus_type, NULL, hdev, __check_hid_generic);
}
#endif

static bool hid_generic_match(struct hid_device *hdev,
			      bool ignore_special_driver)
{
	if (ignore_special_driver)
		return true;

	if (hdev->quirks & HID_QUIRK_IGNORE_SPECIAL_DRIVER)
		return true;

	if (hdev->quirks & HID_QUIRK_HAVE_SPECIAL_DRIVER)
		return false;

	/*
	 * If any other driver wants the device, leave the device to this other
	 * driver.
	 */
#ifdef __SAFE_C__
	if (hid_generic_has_other_drv(hdev))
		return false;
#else
	if (bus_for_each_drv(&hid_bus_type, NULL, hdev, __check_hid_generic))
		return false;
#endif

	return true;
}

static int hid_generic_probe(struct hid_device *hdev,
			     const struct hid_device_id *id)
{
	int ret;

	hdev->quirks |= HID_QUIRK_INPUT_PER_APP;

	ret = hid_parse(hdev);
	if (ret)
		return ret;

	return hid_hw_start(hdev, HID_CONNECT_DEFAULT);
}

static int hid_generic_reset_resume(struct hid_device *hdev)
{
	if (hdev->claimed & HID_CLAIMED_INPUT)
		hidinput_reset_resume(hdev);

	return 0;
}

static const struct hid_device_id hid_table[] = {
	{ HID_DEVICE(HID_BUS_ANY, HID_GROUP_ANY, HID_ANY_ID, HID_ANY_ID) },
	{ }
};
#ifndef __SAFE_C__
MODULE_DEVICE_TABLE(hid, hid_table);
#endif

__unsafe static struct hid_driver hid_generic = {
	.name = "hid-generic",
	.id_table = hid_table,
	.match = hid_generic_match,
	.probe = hid_generic_probe,
	.reset_resume = hid_generic_reset_resume,
};
#ifdef __SAFE_C__
__unsafe static __always_inline int __safec_hid_generic_register(void)
{
	return hid_register_driver(&hid_generic);
}

__unsafe static __always_inline void __safec_hid_generic_unregister(void)
{
	hid_unregister_driver(&hid_generic);
}

static int __init hid_generic_init(void)
{
	return __safec_hid_generic_register();
}
module_init(hid_generic_init);

static void __exit hid_generic_exit(void)
{
	__safec_hid_generic_unregister();
}
#if defined(__SAFE_C__) && !defined(MODULE)
static const struct {
	exitcall_t fn;
} __exitcall_hid_generic_exit __exit_call = { hid_generic_exit };
#else
module_exit(hid_generic_exit);
#endif
#else
module_hid_driver(hid_generic);
#endif

MODULE_AUTHOR("Henrik Rydberg");
MODULE_DESCRIPTION("HID generic driver");
MODULE_LICENSE("GPL");

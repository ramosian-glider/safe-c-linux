// SPDX-License-Identifier: GPL-2.0
#include <linux/unistd.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/initrd.h>

#include "do_mounts.h"

unsigned long initrd_start, initrd_end;
int initrd_below_start_ok;
__unsafe static int __initdata mount_initrd = 1;

phys_addr_t phys_initrd_start __initdata;
unsigned long phys_initrd_size __initdata;

static int __init no_initrd(char *__safec_nullable str)
{
	pr_warn("noinitrd option is deprecated and will be removed soon\n");
	mount_initrd = 0;
	return 1;
}

__setup("noinitrd", no_initrd);

__unsafe static __always_inline bool
parse_initrdmem(const char *__single __safec_noescape raw,
		phys_addr_t *start_out, unsigned long *size_out)
{
	const char *__null_terminated p =
		__unsafe_forge_null_terminated(const char *, raw);
	char *_Unchecked __single endp;
	phys_addr_t start;

	start = memparse(p, &endp);
	if (*endp == ',') {
		const char *__bidi_indexable next =
			__unsafe_forge_bidi_indexable(const char *, endp, 2);

		*start_out = start;
		*size_out = memparse(__unsafe_forge_null_terminated(const char *,
								    next + 1),
				     NULL);
		return true;
	}
	return false;
}

static int __init early_initrdmem(char *__safec_nullable p)
{
	phys_addr_t start;
	unsigned long size;

	if (!p)
		return -EINVAL;

	if (parse_initrdmem(p, &start, &size)) {
		phys_initrd_start = start;
		phys_initrd_size = size;
	}
	return 0;
}
early_param("initrdmem", early_initrdmem);

static int __init early_initrd(char *__safec_nullable p)
{
	if (!p)
		return -EINVAL;
	return early_initrdmem(p);
}
early_param("initrd", early_initrd);

void __init initrd_load(void)
{
	if (mount_initrd) {
		create_dev("/dev/ram", Root_RAM0);
		/*
		 * Load the initrd data into /dev/ram0.
		 */
		if (rd_load_image()) {
			pr_warn("using deprecated initrd support, will be removed in January 2027; "
				"use initramfs instead or (as a last resort) /sys/firmware/initrd; "
				"see section \"Workaround\" in "
				"https://lore.kernel.org/lkml/20251010094047.3111495-1-safinaskar@gmail.com\n");
		}
	}
	init_unlink("/initrd.image");
}

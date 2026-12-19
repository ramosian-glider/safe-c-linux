// SPDX-License-Identifier: GPL-2.0-only
/*
 * linux/lib/zlib_inflate/inflate_syms.c
 *
 * Exported symbols for the inflate functionality.
 *
 */

#include <linux/module.h>
#include <linux/init.h>

#include <linux/zlib.h>

#ifdef __SAFE_C__
#undef MODULE_INFO
#define MODULE_INFO(tag, info)					  \
	static const char __UNIQUE_ID(modinfo)[]		  \
		__used __section(".modinfo") __aligned(1)	  \
		= __MODULE_INFO_PREFIX __stringify(tag) "=" info
#endif

EXPORT_SYMBOL(zlib_inflate_workspacesize);
EXPORT_SYMBOL(zlib_inflate);
EXPORT_SYMBOL(zlib_inflateInit2);
EXPORT_SYMBOL(zlib_inflateEnd);
EXPORT_SYMBOL(zlib_inflateReset);
EXPORT_SYMBOL(zlib_inflateIncomp); 
EXPORT_SYMBOL(zlib_inflate_blob);
MODULE_DESCRIPTION("Data decompression using the deflation algorithm");
MODULE_LICENSE("GPL");

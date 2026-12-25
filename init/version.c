// SPDX-License-Identifier: GPL-2.0-only
/*
 *  linux/init/version.c
 *
 *  Copyright (C) 1992  Theodore Ts'o
 *
 *  May be freely distributed as part of Linux.
 */

#include <generated/compile.h>
#include <linux/build-salt.h>
#include <linux/elfnote-lto.h>
#include <linux/export.h>
#include <linux/init.h>
#include <linux/printk.h>
#include <linux/uts.h>
#include <linux/utsname.h>
#include <linux/proc_ns.h>

#ifdef __SAFE_C__
__unsafe static __always_inline ssize_t
__ksc_copy_early_hostname(char *arg, size_t bufsize)
{
	const char *__null_terminated s =
		__unsafe_forge_null_terminated(const char *, arg);

	return strscpy(init_uts_ns.name.nodename, s, bufsize);
}
#endif

static int __init early_hostname(char *__safec_nullable arg)
{
	size_t bufsize = sizeof(init_uts_ns.name.nodename);
	size_t maxlen  = bufsize - 1;

	if (!arg)
		return -EINVAL;

#ifdef __SAFE_C__
	if (__ksc_copy_early_hostname(arg, bufsize) < 0)
		pr_warn("hostname parameter exceeds %zu characters and will be truncated\n",
			maxlen);
#else
	if (strscpy(init_uts_ns.name.nodename, arg, bufsize) < 0)
		pr_warn("hostname parameter exceeds %zu characters and will be truncated\n",
			maxlen);
#endif

	return 0;
}
early_param("hostname", early_hostname);

const char linux_proc_banner[] =
	"%s version %s"
	" (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST ")"
	" (" LINUX_COMPILER ") %s\n";

BUILD_SALT;
BUILD_LTO_INFO;

/*
 * init_uts_ns and linux_banner contain the build version and timestamp,
 * which are really fixed at the very last step of build process.
 * They are compiled with __weak first, and without __weak later.
 */

#ifndef __SAFE_C__
struct uts_namespace init_uts_ns __weak;
const char linux_banner[] __weak;

#include "version-timestamp.c"
#endif

EXPORT_SYMBOL_GPL(init_uts_ns);

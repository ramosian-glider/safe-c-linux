/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __LINUX_KBUILD_H
#define __LINUX_KBUILD_H

#ifdef __SAFE_C__
#define DEFINE(sym, val) \
	do { __unsafe { asm volatile("\n.ascii \"->" #sym " %0 " #val "\"" : : "i" (val)); } } while (0)

#define BLANK() do { __unsafe { asm volatile("\n.ascii \"->\"" : : ); } } while (0)

#define OFFSET(sym, str, mem) \
	DEFINE(sym, offsetof(struct str, mem))

#define COMMENT(x) \
	do { __unsafe { asm volatile("\n.ascii \"->#" x "\""); } } while (0)
#else
#define DEFINE(sym, val) \
	asm volatile("\n.ascii \"->" #sym " %0 " #val "\"" : : "i" (val))

#define BLANK() asm volatile("\n.ascii \"->\"" : : )

#define OFFSET(sym, str, mem) \
	DEFINE(sym, offsetof(struct str, mem))

#define COMMENT(x) \
	asm volatile("\n.ascii \"->#" x "\"")
#endif

#endif

/* SPDX-License-Identifier: GPL-2.0 */
#ifndef BOOT_COMPRESSED_ERROR_H
#define BOOT_COMPRESSED_ERROR_H

#include <linux/compiler.h>

#ifdef __SAFE_C__
void warn(const char *__null_terminated m);
void error(const char *__null_terminated m) __noreturn;
#else
void warn(const char *m);
void error(char *m) __noreturn;
#endif

#endif /* BOOT_COMPRESSED_ERROR_H */

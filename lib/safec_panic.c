// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal Safe-C runtime panic printer for kernel space.
 * Clang's __safec_panic_at() calls fflush(NULL) and dprintf(2, fmt, ...)
 * immediately before trapping on runtime Safe-C checks.
 */

#ifdef __SAFE_C__
#include <linux/printk.h>
#include <linux/stdarg.h>

int fflush(void *__safec_nullable stream);
__unsafe int fflush(void *__safec_nullable stream)
{
	return 0;
}

__unsafe __attribute__((__format__(__printf__, 2, 3)))
int dprintf(int fd, const char *__null_terminated fmt, ...)
{
	va_list args;
	int ret;

	va_start(args, fmt);
	ret = vprintk(fmt, args);
	va_end(args);
	return ret;
}
#endif

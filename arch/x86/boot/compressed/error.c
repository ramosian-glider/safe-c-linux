// SPDX-License-Identifier: GPL-2.0
/*
 * Callers outside of misc.c need access to the error reporting routines,
 * but the *_putstr() functions need to stay in misc.c because of how
 * memcpy() and memmove() are defined for the compressed boot environment.
 */
#include "misc.h"
#include "error.h"

void warn(const char *__null_terminated m)
{
	error_putstr("\n\n");
	error_putstr(m);
	error_putstr("\n\n");
}

#ifdef __SAFE_C__
__unsafe void error(const char *__null_terminated m)
#else
void error(char *m)
#endif
{
	warn(m);
	error_putstr(" -- System halted");

	while (1)
		asm("hlt");
}

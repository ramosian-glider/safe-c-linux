// SPDX-License-Identifier: GPL-2.0
#include "misc.h"

#include <asm/bootparam.h>

static unsigned long fs;
static inline void set_fs(unsigned long seg)
{
	fs = seg << 4;  /* shift it back */
}
typedef unsigned long addr_t;
static inline char rdfs8(addr_t addr)
{
	__unsafe { return *__unsafe_forge_single(char *, fs + addr); }
}
#include "../cmdline.c"
unsigned long get_cmd_line_ptr(void)
{
#ifdef __SAFE_C__
	struct boot_params *bp = boot_params_ptr;

	if (!bp)
		return 0;
#else
	struct boot_params *bp = boot_params_ptr;
#endif
	unsigned long cmd_line_ptr = bp->hdr.cmd_line_ptr;

	cmd_line_ptr |= (u64)bp->ext_cmd_line_ptr << 32;

	return cmd_line_ptr;
}
int cmdline_find_option(const char *option, char *__safec_counted_by(bufsize) buffer, int bufsize)
{
	return __cmdline_find_option(get_cmd_line_ptr(), option, buffer, bufsize);
}
int cmdline_find_option_bool(const char *option)
{
	return __cmdline_find_option_bool(get_cmd_line_ptr(), option);
}

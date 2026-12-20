/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_CMDLINE_H
#define _ASM_X86_CMDLINE_H

#include <asm/setup.h>

__unsafe extern char builtin_cmdline[COMMAND_LINE_SIZE];

int cmdline_find_option_bool(const char *__safec_counted_by_or_null(COMMAND_LINE_SIZE) cmdline_ptr,
			     const char *option);
int cmdline_find_option(const char *__safec_counted_by_or_null(COMMAND_LINE_SIZE) cmdline_ptr,
			const char *option,
			char *__safec_counted_by(bufsize) buffer, int bufsize);

#endif /* _ASM_X86_CMDLINE_H */

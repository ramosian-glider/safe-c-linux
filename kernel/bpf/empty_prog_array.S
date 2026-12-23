/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>

	.data
	.balign 8
SYM_DATA_START(bpf_empty_prog_array)
	.zero 40
SYM_DATA_END(bpf_empty_prog_array)

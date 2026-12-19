/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_SWAB_H
#define _LINUX_SWAB_H

#include <uapi/linux/swab.h>

# define swab16 __swab16
# define swab32 __swab32
# define swab64 __swab64
# define swab __swab
# define swahw32 __swahw32
# define swahb32 __swahb32
# define swab16p __swab16p
# define swab32p __swab32p
# define swab64p __swab64p
# define swahw32p __swahw32p
# define swahb32p __swahb32p
# define swab16s __swab16s
# define swab32s __swab32s
# define swab64s __swab64s
# define swahw32s __swahw32s
# define swahb32s __swahb32s

#ifdef __SAFE_C__
#define __safec_swab_cb(n) __counted_by(n)
#else
#define __safec_swab_cb(n)
#endif

static inline void swab16_array(u16 *__safec_swab_cb(words) buf, unsigned int words)
{
	unsigned int i;

	for (i = 0; i < words; i++)
		swab16s(&buf[i]);
}

static inline void swab32_array(u32 *__safec_swab_cb(words) buf, unsigned int words)
{
	unsigned int i;

	for (i = 0; i < words; i++)
		swab32s(&buf[i]);
}

static inline void swab64_array(u64 *__safec_swab_cb(words) buf, unsigned int words)
{
	unsigned int i;

	for (i = 0; i < words; i++)
		swab64s(&buf[i]);
}

#undef __safec_swab_cb

#endif /* _LINUX_SWAB_H */

/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_TIME_H
#define _ASM_X86_TIME_H

#include <linux/clocksource.h>
#include <asm/mc146818rtc.h>

extern void hpet_time_init(void);
extern bool pit_timer_init(void);

#ifdef __SAFE_C__
struct safec_global_clock_event_box {
	struct clock_event_device *_Unchecked __safec_nullable ptr;
};
__unsafe extern struct safec_global_clock_event_box __safec_global_clock_event_box;
#define global_clock_event (__safec_global_clock_event_box.ptr)
#else
extern struct clock_event_device *__safec_nullable global_clock_event;
#endif

#endif /* _ASM_X86_TIME_H */

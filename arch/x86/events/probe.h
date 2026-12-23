/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __ARCH_X86_EVENTS_PROBE_H__
#define __ARCH_X86_EVENTS_PROBE_H__
#include <linux/sysfs.h>

struct perf_msr {
	u64			msr;
	struct attribute_group	*_Static __safec_nullable grp;
	bool			(*__safec_nullable test)(int idx, void *__safec_nullable data);
	bool			no_check;
	u64			mask;
};

unsigned long
perf_msr_probe(struct perf_msr *__safec_counted_by(cnt) msr, int cnt, bool no_zero, void *_Unchecked __safec_nullable data);

#ifdef __SAFE_C__
#define __PMU_EVENT_GROUP(_name)				\
static const struct {						\
	const struct attribute *_Unchecked __safec_nullable attrs[2]; \
} __attrs_##_name = {						\
	{ &attr_##_name.attr.attr, NULL },			\
}

#define PMU_EVENT_GROUP(_grp, _name)				\
__PMU_EVENT_GROUP(_name);					\
__unsafe static struct attribute_group group_##_name = {	\
	.name  = #_grp,						\
	.attrs_const = __attrs_##_name.attrs,			\
}
#else
#define __PMU_EVENT_GROUP(_name)				\
static struct attribute *attrs_##_name[] = {			\
	&attr_##_name.attr.attr,				\
	NULL,							\
}

#define PMU_EVENT_GROUP(_grp, _name)				\
__PMU_EVENT_GROUP(_name);					\
static struct attribute_group group_##_name = {		\
	.name  = #_grp,						\
	.attrs = attrs_##_name,					\
}
#endif

#endif /* __ARCH_X86_EVENTS_PROBE_H__ */

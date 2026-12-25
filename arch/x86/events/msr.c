// SPDX-License-Identifier: GPL-2.0
#include <linux/perf_event.h>
#include <linux/sysfs.h>
#include <linux/nospec.h>
#include <asm/msr.h>

#include "probe.h"

enum perf_msr_id {
	PERF_MSR_TSC			= 0,
	PERF_MSR_APERF			= 1,
	PERF_MSR_MPERF			= 2,
	PERF_MSR_PPERF			= 3,
	PERF_MSR_SMI			= 4,
	PERF_MSR_PTSC			= 5,
	PERF_MSR_IRPERF			= 6,
	PERF_MSR_THERM			= 7,
	PERF_MSR_EVENT_MAX,
};

static bool test_aperfmperf(int idx, void *__safec_nullable data)
{
	return boot_cpu_has(X86_FEATURE_APERFMPERF);
}

static bool test_ptsc(int idx, void *__safec_nullable data)
{
	return boot_cpu_has(X86_FEATURE_PTSC);
}

static bool test_irperf(int idx, void *__safec_nullable data)
{
	return boot_cpu_has(X86_FEATURE_IRPERF);
}

static bool test_therm_status(int idx, void *__safec_nullable data)
{
	return boot_cpu_has(X86_FEATURE_DTHERM);
}

static bool test_intel(int idx, void *__safec_nullable data)
{
	if (boot_cpu_data.x86_vendor != X86_VENDOR_INTEL)
		return false;

	/* Rely on perf_msr_probe() to check the availability */
	return true;
}

__unsafe PMU_EVENT_ATTR_STRING(tsc,				attr_tsc,		"event=0x00"	);
__unsafe PMU_EVENT_ATTR_STRING(aperf,				attr_aperf,		"event=0x01"	);
__unsafe PMU_EVENT_ATTR_STRING(mperf,				attr_mperf,		"event=0x02"	);
__unsafe PMU_EVENT_ATTR_STRING(pperf,				attr_pperf,		"event=0x03"	);
__unsafe PMU_EVENT_ATTR_STRING(smi,				attr_smi,		"event=0x04"	);
__unsafe PMU_EVENT_ATTR_STRING(ptsc,				attr_ptsc,		"event=0x05"	);
__unsafe PMU_EVENT_ATTR_STRING(irperf,				attr_irperf,		"event=0x06"	);
__unsafe PMU_EVENT_ATTR_STRING(cpu_thermal_margin,		attr_therm,		"event=0x07"	);
__unsafe PMU_EVENT_ATTR_STRING(cpu_thermal_margin.snapshot,	attr_therm_snap,	"1"		);
__unsafe PMU_EVENT_ATTR_STRING(cpu_thermal_margin.unit,		attr_therm_unit,	"C"		);

__unsafe static unsigned long msr_mask;

PMU_EVENT_GROUP(events, aperf);
PMU_EVENT_GROUP(events, mperf);
PMU_EVENT_GROUP(events, pperf);
PMU_EVENT_GROUP(events, smi);
PMU_EVENT_GROUP(events, ptsc);
PMU_EVENT_GROUP(events, irperf);

static const struct {
	const struct attribute *_Unchecked __safec_nullable attrs[4];
} attrs_therm = {
	{
		&attr_therm.attr.attr,
		&attr_therm_snap.attr.attr,
		&attr_therm_unit.attr.attr,
		NULL,
	}
};

__unsafe static struct attribute_group group_therm = {
	.name = "events",
	.attrs_const = attrs_therm.attrs,
};

__unsafe static struct perf_msr msr[] = {
	[PERF_MSR_TSC]		= { .no_check = true,								},
	[PERF_MSR_APERF]	= { MSR_IA32_APERF,		&group_aperf,		test_aperfmperf,	},
	[PERF_MSR_MPERF]	= { MSR_IA32_MPERF,		&group_mperf,		test_aperfmperf,	},
	[PERF_MSR_PPERF]	= { MSR_PPERF,			&group_pperf,		test_intel,		},
	[PERF_MSR_SMI]		= { MSR_SMI_COUNT,		&group_smi,		test_intel,		},
	[PERF_MSR_PTSC]		= { MSR_F15H_PTSC,		&group_ptsc,		test_ptsc,		},
	[PERF_MSR_IRPERF]	= { MSR_F17H_IRPERF,		&group_irperf,		test_irperf,		},
	[PERF_MSR_THERM]	= { MSR_IA32_THERM_STATUS,	&group_therm,		test_therm_status,	},
};

static const struct {
	const struct attribute *_Unchecked __safec_nullable attrs[2];
} events_attrs = {
	{
		&attr_tsc.attr.attr,
		NULL,
	}
};

__unsafe static struct attribute_group events_attr_group = {
	.name = "events",
	.attrs_const = events_attrs.attrs,
};

PMU_FORMAT_ATTR_SHOW(event, "config:0-63")
__unsafe static struct device_attribute format_attr_event = __ATTR_RO(event);

static const struct {
	const struct attribute *_Unchecked __safec_nullable attrs[2];
} format_attrs = {
	{
		&format_attr_event.attr,
		NULL,
	}
};
__unsafe static struct attribute_group format_attr_group = {
	.name = "format",
	.attrs_const = format_attrs.attrs,
};

__unsafe static struct {
	const struct attribute_group *_Unchecked __safec_nullable groups[3];
} attr_groups = {
	{
		&events_attr_group,
		&format_attr_group,
		NULL,
	}
};

__unsafe static struct {
	const struct attribute_group *_Unchecked __safec_nullable groups[8];
} attr_update = {
	{
		&group_aperf,
		&group_mperf,
		&group_pperf,
		&group_smi,
		&group_ptsc,
		&group_irperf,
		&group_therm,
		NULL,
	}
};

__unsafe static __always_inline int msr_event_pmu_type(struct perf_event *event)
{
	return event->pmu->type;
}

__unsafe static __always_inline unsigned long msr_nospec_cfg(unsigned long cfg)
{
	return array_index_nospec(cfg, PERF_MSR_EVENT_MAX);
}

static int msr_event_init(struct perf_event *event)
{
	u64 cfg = event->attr.config;

	if (event->attr.type != msr_event_pmu_type(event))
		return -ENOENT;

	/* unsupported modes and filters */
	if (event->attr.sample_period) /* no sampling */
		return -EINVAL;

	if (cfg >= PERF_MSR_EVENT_MAX)
		return -EINVAL;

	cfg = msr_nospec_cfg((unsigned long)cfg);

	if (!(msr_mask & (1 << cfg)))
		return -EINVAL;

	event->hw.idx		= -1;
	event->hw.event_base	= msr[cfg].msr;
	event->hw.config	= cfg;

	return 0;
}

static inline u64 msr_read_counter(struct perf_event *event)
{
	u64 now;

	if (event->hw.event_base)
		rdmsrq(event->hw.event_base, now);
	else
		now = rdtsc_ordered();

	return now;
}

static void msr_event_update(struct perf_event *event)
{
	u64 prev, now;
	s64 delta;

	/* Careful, an NMI might modify the previous event value: */
	prev = local64_read(&event->hw.prev_count);
	do {
		now = msr_read_counter(event);
	} while (!local64_try_cmpxchg(&event->hw.prev_count, &prev, now));

	delta = now - prev;
	if (unlikely(event->hw.event_base == MSR_SMI_COUNT)) {
		delta = sign_extend64(delta, 31);
		local64_add(delta, &event->count);
	} else if (unlikely(event->hw.event_base == MSR_IA32_THERM_STATUS)) {
		/* If valid, extract digital readout, otherwise set to -1: */
		now = now & (1ULL << 31) ? (now >> 16) & 0x3f :  -1;
		local64_set(&event->count, now);
	} else {
		local64_add(delta, &event->count);
	}
}

static void msr_event_start(struct perf_event *event, int flags)
{
	u64 now = msr_read_counter(event);

	local64_set(&event->hw.prev_count, now);
}

static void msr_event_stop(struct perf_event *event, int flags)
{
	msr_event_update(event);
}

static void msr_event_del(struct perf_event *event, int flags)
{
	msr_event_stop(event, PERF_EF_UPDATE);
}

static int msr_event_add(struct perf_event *event, int flags)
{
	if (flags & PERF_EF_START)
		msr_event_start(event, flags);

	return 0;
}

__unsafe static struct pmu pmu_msr = {
	.task_ctx_nr	= perf_sw_context,
	.attr_groups	= attr_groups.groups,
	.event_init	= msr_event_init,
	.add		= msr_event_add,
	.del		= msr_event_del,
	.start		= msr_event_start,
	.stop		= msr_event_stop,
	.read		= msr_event_update,
	.capabilities	= PERF_PMU_CAP_NO_INTERRUPT | PERF_PMU_CAP_NO_EXCLUDE,
	.attr_update	= attr_update.groups,
};

__unsafe static __always_inline void __ksc_register_msr_pmu(void)
{
	perf_pmu_register(&pmu_msr, "msr", -1);
}

static int __init msr_init(void)
{
	if (!boot_cpu_has(X86_FEATURE_TSC)) {
		pr_cont("no MSR PMU driver.\n");
		return 0;
	}

	msr_mask = perf_msr_probe(msr, PERF_MSR_EVENT_MAX, true, NULL);
	__ksc_register_msr_pmu();

	return 0;
}
device_initcall(msr_init);

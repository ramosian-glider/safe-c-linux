// SPDX-License-Identifier: GPL-2.0
#include <linux/export.h>
#include <linux/types.h>
#include <linux/bits.h>

#include <asm/msr.h>
#include "probe.h"

static umode_t
not_visible(struct kobject *kobj, struct attribute *attr, int i)
{
	return 0;
}

__unsafe static inline void
__probe_set_visible(struct attribute_group *grp, bool visible)
{
	grp->is_visible = visible ? NULL : not_visible;
}

__unsafe static inline bool
__probe_test(const struct perf_msr *m, int bit, void *_Unchecked __safec_nullable data)
{
	return m->test(bit, (void *)data);
}

/*
 * Accepts msr[] array with non populated entries as long as either
 * msr[i].msr is 0 or msr[i].grp is NULL. Note that the default sysfs
 * visibility is visible when group->is_visible callback is set.
 */
unsigned long
perf_msr_probe(struct perf_msr *__safec_counted_by(cnt) msr, int cnt, bool zero, void *_Unchecked __safec_nullable data)
{
	unsigned long avail = 0;
	unsigned int bit;
	u64 val;

	if (cnt >= BITS_PER_LONG)
		return 0;

	for (bit = 0; bit < cnt; bit++) {
		if (!msr[bit].no_check) {
			struct attribute_group *__safec_nullable grp = msr[bit].grp;
			u64 mask;

			/* skip entry with no group */
			if (!grp)
				continue;

			__probe_set_visible(grp, false);

			/* skip unpopulated entry */
			if (!msr[bit].msr)
				continue;

			if (msr[bit].test && !__probe_test(&msr[bit], bit, data))
				continue;
			/* Virt sucks; you cannot tell if a R/O MSR is present :/ */
			if (rdmsrq_safe(msr[bit].msr, &val))
				continue;

			mask = msr[bit].mask;
			if (!mask)
				mask = ~0ULL;
			/* Disable zero counters if requested. */
			if (!zero && !(val & mask))
				continue;

			__probe_set_visible(grp, true);
		}
		avail |= BIT(bit);
	}

	return avail;
}
EXPORT_SYMBOL_GPL(perf_msr_probe);

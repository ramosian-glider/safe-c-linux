// SPDX-License-Identifier: GPL-2.0
#include <asm/cpu_device_id.h>
#include <asm/cpufeature.h>
#include <linux/cpu.h>
#include <linux/export.h>
#include <linux/slab.h>

/**
 * x86_match_cpu - match current CPU against an array of x86_cpu_ids
 * @match: Pointer to array of x86_cpu_ids. Last entry terminated with
 *         {}.
 *
 * Return the entry if the current CPU matches the entries in the
 * passed x86_cpu_id match table. Otherwise NULL.  The match table
 * contains vendor (X86_VENDOR_*), family, model and feature bits or
 * respective wildcard entries.
 *
 * A typical table entry would be to match a specific CPU
 *
 * X86_MATCH_VFM_FEATURE(INTEL_BROADWELL, X86_FEATURE_ANY, NULL);
 *
 * Fields can be wildcarded with %X86_VENDOR_ANY, %X86_FAMILY_ANY,
 * %X86_MODEL_ANY, %X86_FEATURE_ANY (except for vendor)
 *
 * asm/cpu_device_id.h contains a set of useful macros which are shortcuts
 * for various common selections. The above can be shortened to:
 *
 * X86_MATCH_VFM(INTEL_BROADWELL, NULL);
 *
 * Arrays used to match for this should also be declared using
 * MODULE_DEVICE_TABLE(x86cpu, ...)
 *
 * This always matches against the boot cpu, assuming models and features are
 * consistent over all CPUs.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline const struct x86_cpu_id *
__safec_next_cpu_id(const struct x86_cpu_id *m)
{
	return __unsafe_forge_single(const struct x86_cpu_id *,
				     (unsigned long)m + sizeof(*m));
}
#endif

const struct x86_cpu_id *__safec_nullable x86_match_cpu(const struct x86_cpu_id *match)
{
	const struct x86_cpu_id *m;
	struct cpuinfo_x86 *c = &boot_cpu_data;

	for (m = match; m->flags & X86_CPU_ID_FLAG_ENTRY_VALID;) {
		if (m->vendor != X86_VENDOR_ANY && c->x86_vendor != m->vendor)
			goto next;
		if (m->family != X86_FAMILY_ANY && c->x86 != m->family)
			goto next;
		if (m->model != X86_MODEL_ANY && c->x86_model != m->model)
			goto next;
		if (m->steppings != X86_STEPPING_ANY &&
		    !(BIT(c->x86_stepping) & m->steppings))
			goto next;
		if (m->platform_mask != X86_PLATFORM_ANY &&
		    !(BIT(c->intel_platform_id) & m->platform_mask))
			goto next;
		if (m->feature != X86_FEATURE_ANY && !cpu_has(c, m->feature))
			goto next;
		if (m->type != X86_CPU_TYPE_ANY && c->topo.cpu_type != m->type)
			goto next;
		return m;
next:
#ifdef __SAFE_C__
		m = __safec_next_cpu_id(m);
#else
		m++;
#endif
	}
	return NULL;
}
EXPORT_SYMBOL(x86_match_cpu);

bool x86_match_min_microcode_rev(const struct x86_cpu_id *table)
{
	const struct x86_cpu_id *res = x86_match_cpu(table);

	if (!res || res->driver_data > boot_cpu_data.microcode)
		return false;

	return true;
}
EXPORT_SYMBOL_GPL(x86_match_min_microcode_rev);

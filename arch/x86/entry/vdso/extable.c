// SPDX-License-Identifier: GPL-2.0
#include <linux/err.h>
#include <linux/mm.h>
#include <asm/current.h>
#include <asm/traps.h>
#include <asm/vdso.h>

struct vdso_exception_table_entry {
	int insn, fixup;
};

#ifdef __SAFE_C__
__unsafe static __always_inline bool
__safec_vdso_extable_lookup(unsigned long ip, unsigned long *fixup_ip)
{
	const struct vdso_image *image = current->mm->context.vdso_image;
	const struct vdso_exception_table_entry *extable;
	unsigned int nr_entries, i;
	unsigned long base;

	if (!current->mm->context.vdso || !image->extable)
		return false;

	base = (unsigned long)current->mm->context.vdso + image->extable_base;
	nr_entries = image->extable_len / sizeof(*extable);
	extable = __unsafe_forge_bidi_indexable(
		const struct vdso_exception_table_entry *,
		image->extable, image->extable_len);

	for (i = 0; i < nr_entries; i++) {
		if (ip == base + extable[i].insn) {
			*fixup_ip = base + extable[i].fixup;
			return true;
		}
	}

	return false;
}
#endif

bool fixup_vdso_exception(struct pt_regs *regs, int trapnr,
			  unsigned long error_code, unsigned long fault_addr)
{
#ifdef __SAFE_C__
	unsigned long fixup_ip;

	/*
	 * Do not attempt to fixup #DB or #BP.  It's impossible to identify
	 * whether or not a #DB/#BP originated from within an SGX enclave and
	 * SGX enclaves are currently the only use case for vDSO fixup.
	 */
	if (trapnr == X86_TRAP_DB || trapnr == X86_TRAP_BP)
		return false;

	if (!__safec_vdso_extable_lookup(regs->ip, &fixup_ip))
		return false;

	regs->ip = fixup_ip;
	regs->di = trapnr;
	regs->si = error_code;
	regs->dx = fault_addr;
	return true;
#else
	const struct vdso_image *image = current->mm->context.vdso_image;
	const struct vdso_exception_table_entry *extable;
	unsigned int nr_entries, i;
	unsigned long base;

	/*
	 * Do not attempt to fixup #DB or #BP.  It's impossible to identify
	 * whether or not a #DB/#BP originated from within an SGX enclave and
	 * SGX enclaves are currently the only use case for vDSO fixup.
	 */
	if (trapnr == X86_TRAP_DB || trapnr == X86_TRAP_BP)
		return false;

	if (!current->mm->context.vdso)
		return false;

	base =  (unsigned long)current->mm->context.vdso + image->extable_base;
	nr_entries = image->extable_len / (sizeof(*extable));
	extable = image->extable;

	for (i = 0; i < nr_entries; i++) {
		if (regs->ip == base + extable[i].insn) {
			regs->ip = base + extable[i].fixup;
			regs->di = trapnr;
			regs->si = error_code;
			regs->dx = fault_addr;
			return true;
		}
	}

	return false;
#endif
}

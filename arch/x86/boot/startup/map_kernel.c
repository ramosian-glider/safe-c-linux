// SPDX-License-Identifier: GPL-2.0

#include <linux/init.h>
#include <linux/linkage.h>
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/pgtable.h>

#include <asm/init.h>
#include <asm/sections.h>
#include <asm/setup.h>
#include <asm/sev.h>

__unsafe extern pmd_t early_dynamic_pgts[EARLY_DYNAMIC_PAGE_TABLES][PTRS_PER_PMD];
__unsafe extern unsigned int next_early_pgt;

typedef pmd_t early_pgt_row_t[PTRS_PER_PMD];

__unsafe static __always_inline unsigned long
startup_rip_rel_bss_decrypted_start(void)
{
#ifdef __SAFE_C__
	return (unsigned long)rip_rel_ptr(
		__unsafe_forge_single(void *, (unsigned long)__start_bss_decrypted));
#else
	return (unsigned long)rip_rel_ptr(__start_bss_decrypted);
#endif
}

__unsafe static __always_inline unsigned long
startup_rip_rel_bss_decrypted_end(void)
{
#ifdef __SAFE_C__
	return (unsigned long)rip_rel_ptr(
		__unsafe_forge_single(void *, (unsigned long)__end_bss_decrypted));
#else
	return (unsigned long)rip_rel_ptr(__end_bss_decrypted);
#endif
}

__unsafe static __always_inline unsigned long startup_rip_rel_text(void)
{
#ifdef __SAFE_C__
	return (unsigned long)rip_rel_ptr(
		__unsafe_forge_single(void *, (unsigned long)_text));
#else
	return (unsigned long)rip_rel_ptr(_text);
#endif
}

__unsafe static __always_inline unsigned long startup_rip_rel_end(void)
{
#ifdef __SAFE_C__
	return (unsigned long)rip_rel_ptr(
		__unsafe_forge_single(void *, (unsigned long)_end));
#else
	return (unsigned long)rip_rel_ptr(_end);
#endif
}

__unsafe static __always_inline void
startup_clear_bss_decrypted_pmd(unsigned long p2v_offset)
{
#ifdef __SAFE_C__
	pmdval_t *__bidi_indexable pmd = __unsafe_forge_bidi_indexable(
		pmdval_t *, rip_rel_ptr(level2_kernel_pgt),
		PTRS_PER_PMD * sizeof(pmdval_t));
#else
	pmdval_t *pmd = rip_rel_ptr(level2_kernel_pgt);
#endif
	unsigned long paddr = startup_rip_rel_bss_decrypted_start();
	unsigned long paddr_end = startup_rip_rel_bss_decrypted_end();
	int i;

	for (; paddr < paddr_end; paddr += PMD_SIZE) {
		/*
		 * On SNP, transition the page to shared in the RMP table so that
		 * it is consistent with the page table attribute change.
		 *
		 * __start_bss_decrypted has a virtual address in the high range
		 * mapping (kernel .text). PVALIDATE, by way of
		 * early_snp_set_memory_shared(), requires a valid virtual
		 * address but the kernel is currently running off of the identity
		 * mapping so use the PA to get a *currently* valid virtual address.
		 */
		early_snp_set_memory_shared(paddr, paddr, PTRS_PER_PMD);

		i = pmd_index(paddr - p2v_offset);
		pmd[i] -= sme_get_me_mask();
	}
}

__unsafe static __always_inline void
startup_relocate_kernel_pgts(unsigned long load_delta, bool la57)
{
#ifdef __SAFE_C__
	pgdval_t *__bidi_indexable pgd = __unsafe_forge_bidi_indexable(
		pgdval_t *, rip_rel_ptr(early_top_pgt),
		PTRS_PER_PGD * sizeof(pgdval_t));
#else
	pgdval_t *pgd = rip_rel_ptr(early_top_pgt);
#endif
	int i;

	pgd[pgd_index(__START_KERNEL_map)] += load_delta;

	if (la57) {
#ifdef __SAFE_C__
		p4dval_t *__bidi_indexable p4d = __unsafe_forge_bidi_indexable(
			p4dval_t *, rip_rel_ptr(level4_kernel_pgt),
			PTRS_PER_P4D * sizeof(p4dval_t));
#else
		p4dval_t *p4d = rip_rel_ptr(level4_kernel_pgt);
#endif

		p4d[MAX_PTRS_PER_P4D - 1] += load_delta;
		pgd[pgd_index(__START_KERNEL_map)] = (pgdval_t)p4d | _PAGE_TABLE;
	}

	level3_kernel_pgt[PTRS_PER_PUD - 2].pud += load_delta;
	level3_kernel_pgt[PTRS_PER_PUD - 1].pud += load_delta;

	for (i = FIXMAP_PMD_TOP; i > FIXMAP_PMD_TOP - FIXMAP_PMD_NUM; i--)
		level2_fixmap_pgt[i].pmd += load_delta;
}

__unsafe static __always_inline void
startup_map_early_identity(unsigned long physaddr, unsigned long va_text,
			   unsigned long va_end, unsigned long pgtable_flags,
			   bool la57)
{
#ifdef __SAFE_C__
	early_pgt_row_t *__bidi_indexable early_pgts = __unsafe_forge_bidi_indexable(
		early_pgt_row_t *, rip_rel_ptr(early_dynamic_pgts),
		sizeof(early_dynamic_pgts));
	pgdval_t *__bidi_indexable pgd = __unsafe_forge_bidi_indexable(
		pgdval_t *, rip_rel_ptr(early_top_pgt),
		PTRS_PER_PGD * sizeof(pgdval_t));
	pudval_t *__bidi_indexable pud = __unsafe_forge_bidi_indexable(
		pudval_t *, &early_pgts[0]->pmd,
		PTRS_PER_PUD * sizeof(pudval_t));
	pmdval_t *__bidi_indexable pmd = __unsafe_forge_bidi_indexable(
		pmdval_t *, &early_pgts[1]->pmd,
		PTRS_PER_PMD * sizeof(pmdval_t));
#else
	pmd_t (*early_pgts)[PTRS_PER_PMD] = rip_rel_ptr(early_dynamic_pgts);
	pgdval_t *pgd = rip_rel_ptr(early_top_pgt);
	pudval_t *pud = (pudval_t *)&early_pgts[0]->pmd;
	pmdval_t *pmd = (pmdval_t *)&early_pgts[1]->pmd;
#endif
	pmdval_t pmd_entry;
	int i;

	next_early_pgt = 2;

	if (la57) {
#ifdef __SAFE_C__
		p4dval_t *__bidi_indexable p4d = __unsafe_forge_bidi_indexable(
			p4dval_t *, &early_pgts[next_early_pgt++]->pmd,
			PTRS_PER_P4D * sizeof(p4dval_t));
#else
		p4dval_t *p4d = (p4dval_t *)&early_pgts[next_early_pgt++]->pmd;
#endif

		i = (physaddr >> PGDIR_SHIFT) % PTRS_PER_PGD;
		pgd[i + 0] = (pgdval_t)p4d + pgtable_flags;
		pgd[i + 1] = (pgdval_t)p4d + pgtable_flags;

		i = physaddr >> P4D_SHIFT;
		p4d[(i + 0) % PTRS_PER_P4D] = (pgdval_t)pud + pgtable_flags;
		p4d[(i + 1) % PTRS_PER_P4D] = (pgdval_t)pud + pgtable_flags;
	} else {
		i = (physaddr >> PGDIR_SHIFT) % PTRS_PER_PGD;
		pgd[i + 0] = (pgdval_t)pud + pgtable_flags;
		pgd[i + 1] = (pgdval_t)pud + pgtable_flags;
	}

	i = physaddr >> PUD_SHIFT;
	pud[(i + 0) % PTRS_PER_PUD] = (pudval_t)pmd + pgtable_flags;
	pud[(i + 1) % PTRS_PER_PUD] = (pudval_t)pmd + pgtable_flags;

	pmd_entry = __PAGE_KERNEL_LARGE_EXEC & ~_PAGE_GLOBAL;
	pmd_entry += sme_get_me_mask();
	pmd_entry += physaddr;

	for (i = 0; i < DIV_ROUND_UP(va_end - va_text, PMD_SIZE); i++) {
		int idx = i + (physaddr >> PMD_SHIFT);

		pmd[idx % PTRS_PER_PMD] = pmd_entry + i * PMD_SIZE;
	}
}

__unsafe static __always_inline void
startup_fixup_level2_kernel_pgt(unsigned long va_text, unsigned long va_end,
				unsigned long load_delta)
{
#ifdef __SAFE_C__
	pmdval_t *__bidi_indexable pmd = __unsafe_forge_bidi_indexable(
		pmdval_t *, rip_rel_ptr(level2_kernel_pgt),
		PTRS_PER_PMD * sizeof(pmdval_t));
#else
	pmdval_t *pmd = rip_rel_ptr(level2_kernel_pgt);
#endif
	int i;

	/* invalidate pages before the kernel image */
	for (i = 0; i < pmd_index(va_text); i++)
		pmd[i] &= ~_PAGE_PRESENT;

	/* fixup pages that are part of the kernel image */
	for (; i <= pmd_index(va_end); i++)
		if (pmd[i] & _PAGE_PRESENT)
			pmd[i] += load_delta;

	/* invalidate pages after the kernel image */
	for (; i < PTRS_PER_PMD; i++)
		pmd[i] &= ~_PAGE_PRESENT;
}

static inline bool check_la57_support(void)
{
	/*
	 * 5-level paging is detected and enabled at kernel decompression
	 * stage. Only check if it has been enabled there.
	 */
	if (!(native_read_cr4() & X86_CR4_LA57))
		return false;

	__pgtable_l5_enabled	= 1;
	pgdir_shift		= 48;
	ptrs_per_p4d		= 512;

	return true;
}

static unsigned long __init sme_postprocess_startup(struct boot_params *bp,
						    unsigned long p2v_offset)
{
	/* Encrypt the kernel and related (if SME is active) */
	sme_encrypt_kernel(bp);

	/*
	 * Clear the memory encryption mask from the .bss..decrypted section.
	 * The bss section will be memset to zero later in the initialization so
	 * there is no need to zero it after changing the memory encryption
	 * attribute.
	 */
	if (sme_get_me_mask())
		startup_clear_bss_decrypted_pmd(p2v_offset);

	/*
	 * Return the SME encryption mask (if SME is active) to be used as a
	 * modifier for the initial pgdir entry programmed into CR3.
	 */
	return sme_get_me_mask();
}

/*
 * This code is compiled using PIC codegen because it will execute from the
 * early 1:1 mapping of memory, which deviates from the mapping expected by the
 * linker. Due to this deviation, taking the address of a global variable will
 * produce an ambiguous result when using the plain & operator.  Instead,
 * rip_rel_ptr() must be used, which will return the RIP-relative address in
 * the 1:1 mapping of memory. Kernel virtual addresses can be determined by
 * subtracting p2v_offset from the RIP-relative address.
 */
unsigned long __init __startup_64(unsigned long p2v_offset,
				  struct boot_params *bp)
{
	unsigned long physaddr = startup_rip_rel_text();
	unsigned long va_text, va_end;
	unsigned long pgtable_flags;
	unsigned long load_delta;
	bool la57;

	la57 = check_la57_support();

	/* Is the address too large? */
	if (physaddr >> MAX_PHYSMEM_BITS)
		for (;;);

	/*
	 * Compute the delta between the address I am compiled to run at
	 * and the address I am actually running at.
	 */
	phys_base = load_delta = __START_KERNEL_map + p2v_offset;

	/* Is the address not 2M aligned? */
	if (load_delta & ~PMD_MASK)
		for (;;);

	va_text = physaddr - p2v_offset;
	va_end  = startup_rip_rel_end() - p2v_offset;

	/* Include the SME encryption mask in the fixup value */
	load_delta += sme_get_me_mask();

	/* Fixup the physical addresses in the page table */
	startup_relocate_kernel_pgts(load_delta, la57);

	/*
	 * Set up the identity mapping for the switchover.  These
	 * entries should *NOT* have the global bit set!  This also
	 * creates a bunch of nonsense entries but that is fine --
	 * it avoids problems around wraparound.
	 */
	pgtable_flags = _KERNPG_TABLE_NOENC + sme_get_me_mask();
	startup_map_early_identity(physaddr, va_text, va_end, pgtable_flags, la57);

	/*
	 * Fixup the kernel text+data virtual addresses. Note that
	 * we might write invalid pmds, when the kernel is relocated
	 * cleanup_highmap() fixes this up along with the mappings
	 * beyond _end.
	 *
	 * Only the region occupied by the kernel image has so far
	 * been checked against the table of usable memory regions
	 * provided by the firmware, so invalidate pages outside that
	 * region. A page table entry that maps to a reserved area of
	 * memory would allow processor speculation into that area,
	 * and on some hardware (particularly the UV platform) even
	 * speculative access to some reserved areas is caught as an
	 * error, causing the BIOS to halt the system.
	 */
	startup_fixup_level2_kernel_pgt(va_text, va_end, load_delta);

	return sme_postprocess_startup(bp, p2v_offset);
}
